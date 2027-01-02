"""Operação SIMULADA de ponta a ponta em cópia isolada (custo 0, sem rede).

Fecha o ciclo que faltava entre aprovação, executor e evidência de
workspace: um executor mock aprovado aplica um plano *declarativo* de
arquivos (escrever/apagar texto) somente dentro da cópia temporária de
``IsolatedWorkspace``, com snapshot antes/depois, diff completo
(criados/modificados/removidos/não verificados), prova de que a origem
não foi alterada e recusa registrada de qualquer tentativa de escrever
fora da cópia.

Regras duras:

* nenhum comando arbitrário é executado e nenhuma rede é usada — o plano
  é dado (``SimulatedFileOperation``), nunca callable/shell;
* o plano entra no payload da aprovação (hash SHA-256): aprovar um plano
  não autoriza outro, e a aprovação continua de uso único (``run_gated``);
* caminho absoluto, ``..``, symlink (alvo ou ancestral), arquivo sensível
  (``.env``/chaves/credenciais), pasta ignorada pela evidência
  (``.git``/``build``/cache — escrever ali sumiria do diff), alvo que é
  pasta/especial, hardlink (escrever atravessaria p/ fora da cópia),
  conflito dentro do próprio plano (arquivo e filho dele), componente
  acima de 255 bytes e profundidade/ignorado além dos limites da
  evidência (escrita invisível ao diff) são recusados *antes* de
  aplicar qualquer operação (plano recusado é atômico: nada é
  aplicado) e ficam registrados;
* plano malformado (tipo errado, campo bytes/surrogate, operação que
  não é ``SimulatedFileOperation``) também é recusa registrada, nunca
  exceção crua antes do gate: ``plan_sha256`` é total sobre dado
  malformado (hash distinto por tipo/valor) e a evidência da recusa é
  limitada e redigida;
* falha de E/S no meio da aplicação desfaz o que já foi aplicado
  (rollback em memória, com tetos pequenos de propósito);
* conteúdo nunca entra na evidência — só hash/tamanho e caminho redigido.

Limite honesto: isto é SIMULAÇÃO local, não autonomia real.  Não instala
nem executa executor real (aider/opencode), não compila Android, não
publica nada e não isola rede/processo — o confinamento vale para este
executor declarativo, que só sabe escrever/apagar dentro da cópia; um
processo externo futuro continuaria precisando de isolamento próprio.
A aprovação exercitada nas simulações é decisão local fictícia, não
autorização humana.
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import stat
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath, PureWindowsPath

from .executors import (
    CostMode, ExecutionEvidence, ExecutionRequest, ExecutionResult,
    ExecutionStatus, run_gated)
from .security import redact_text
from .workspace_evidence import (
    DEFAULT_IGNORE_DIRS, DEFAULT_IGNORE_FILE_PATTERNS, IsolatedWorkspace,
    WorkspaceDiff, WorkspaceLimits, WorkspaceSnapshot, _is_sensitive_name,
    diff_snapshots, snapshot_workspace)

MAX_OPERATIONS = 100
MAX_CONTENT_BYTES = 1024 * 1024
MAX_TOTAL_CONTENT_BYTES = 4 * 1024 * 1024
_KINDS = ("write", "delete")


def _now() -> str:
    return datetime.now(UTC).isoformat()


@dataclass(frozen=True)
class SimulatedFileOperation:
    """Uma operação declarativa do plano simulado (dado, não comando).

    ``path`` inválido/fora da cópia NÃO levanta aqui de propósito: a
    recusa precisa ser registrada na evidência da operação, não virar
    exceção antes do gate.  Quem valida é o executor, antes de aplicar.
    """

    kind: str               # "write" | "delete"
    path: str               # relativo à cópia isolada
    content: str = ""       # só p/ write; nunca entra na evidência

    def content_bytes(self) -> bytes:
        # surrogatepass: conteúdo com surrogate é recusado na validação
        # e nunca escrito, mas hash/evidência não podem explodir antes
        # da recusa registrada (e o hash continua distinto do vazio).
        return self.content.encode("utf-8", "surrogatepass") if isinstance(
            self.content, str) else b""

    def to_evidence(self) -> dict:
        data = self.content_bytes()
        return {
            # kind fora do permitido vira "?": valor cru pode ser enorme
            # ou conter segredo; o motivo da recusa traz trecho redigido.
            "kind": self.kind if self.kind in _KINDS else "?",
            "path": redact_text(self.path)[:512] if isinstance(
                self.path, str) else "?",
            "content_sha256": hashlib.sha256(data).hexdigest()
            if self.kind == "write" else None,
            "content_bytes": len(data) if self.kind == "write" else 0,
        }


def _safe_repr_sha256(value) -> str:
    try:
        text = repr(value)[:2000]
    except Exception:  # repr hostil/quebrado não derruba o hash
        text = f"<{type(value).__name__}>"
    return hashlib.sha256(
        text.encode("utf-8", "surrogatepass")).hexdigest()


def _canonical_value(value):
    """Valor canônico p/ hash: str UTF-8 válida entra crua (compatível
    com o hash histórico); qualquer outro tipo/surrogate entra marcado
    por tipo+hash, sem exceção e sem colidir com a string equivalente."""
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            return {"invalid_str_sha256": _safe_repr_sha256(value)}
        return value
    return {"invalid_type": type(value).__name__,
            "sha256": _safe_repr_sha256(value)}


def _canonical_operation(op):
    if not isinstance(op, SimulatedFileOperation):
        return {"invalid_operation": type(op).__name__,
                "sha256": _safe_repr_sha256(op)}
    return {"kind": _canonical_value(op.kind),
            "path": _canonical_value(op.path),
            "content_sha256": hashlib.sha256(op.content_bytes()).hexdigest()
            if isinstance(op.content, str) else _canonical_value(op.content)}


def plan_sha256(operations) -> str:
    """Hash canônico do plano; é o que a aprovação vincula.

    Total sobre plano malformado: aprovar/recusar nunca explode com
    TypeError/UnicodeEncodeError antes da recusa registrada do
    executor.  Plano legítimo mantém exatamente o hash histórico.
    """
    if isinstance(operations, tuple):
        canonical = [_canonical_operation(op) for op in operations]
    else:
        canonical = {"invalid_operations": type(operations).__name__,
                     "sha256": _safe_repr_sha256(operations)}
    text = json.dumps(canonical, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


@dataclass(frozen=True)
class SimulatedExecutionRequest(ExecutionRequest):
    """ExecutionRequest cujo payload de aprovação inclui o plano exato."""

    operations: tuple[SimulatedFileOperation, ...] = ()

    def approval_payload(self) -> dict:
        return {**super().approval_payload(),
                "simulated_plan_sha256": plan_sha256(self.operations),
                # -1 = plano nem é tupla (recusa registrada no executor,
                # sem TypeError no payload antes do gate).
                "simulated_operations": len(self.operations)
                if isinstance(self.operations, tuple) else -1}


@dataclass(frozen=True)
class RefusedOperation:
    operation: dict         # evidência redigida (sem conteúdo)
    reason: str

    def to_dict(self) -> dict:
        return {"operation": self.operation, "reason": self.reason}


def _blank_refusal(reason: str) -> RefusedOperation:
    return RefusedOperation(
        {"kind": "?", "path": "?", "content_sha256": None,
         "content_bytes": 0}, reason)


def _validate_plan(operations, workdir: Path,
                   limits: WorkspaceLimits | None = None
                   ) -> list[RefusedOperation]:
    """Valida o plano inteiro contra a cópia; lista vazia = pode aplicar.

    Nunca levanta por plano/workdir/limits malformados: devolve recusa
    registrada.  ``limits`` são os mesmos da evidência (snapshot/diff):
    escrever além deles (profundidade, ignorado extra, arquivo maior
    que o teto de hash) sumiria do diff, então recusa aqui também.
    """
    refused: list[RefusedOperation] = []

    def refuse(op, reason: str) -> None:
        refused.append(RefusedOperation(op.to_evidence(), reason))

    if limits is not None and not isinstance(limits, WorkspaceLimits):
        return [_blank_refusal("limits da evidência inválidos")]
    limits = limits or WorkspaceLimits()
    if not isinstance(workdir, Path) or workdir.is_symlink() \
            or not workdir.is_dir():
        return [_blank_refusal(
            "workdir da cópia inválido (não é diretório real)")]
    try:
        workdir = workdir.resolve()
    except (OSError, ValueError):
        return [_blank_refusal("workdir da cópia não verificável")]
    if not isinstance(operations, tuple) or not operations:
        return [RefusedOperation(
            {"kind": "?", "path": "?", "content_sha256": None,
             "content_bytes": 0}, "plano vazio ou não é tupla de operações")]
    if len(operations) > MAX_OPERATIONS:
        return [RefusedOperation(
            {"kind": "?", "path": "?", "content_sha256": None,
             "content_bytes": 0},
            f"plano acima do teto de {MAX_OPERATIONS} operações")]
    total = 0
    seen: set[str] = set()
    planned_files: set[str] = set()   # arquivos que o plano cria/sobrescreve
    planned_dirs: set[str] = set()    # pastas que o plano cria p/ chegar neles
    ignore_dirs = DEFAULT_IGNORE_DIRS | {
        name.casefold() for name in limits.extra_ignore_dirs}
    ignore_patterns = DEFAULT_IGNORE_FILE_PATTERNS \
        + limits.extra_ignore_patterns
    max_content = min(MAX_CONTENT_BYTES, limits.max_file_bytes)
    max_total = min(MAX_TOTAL_CONTENT_BYTES, limits.max_total_bytes)
    for op in operations:
        if not isinstance(op, SimulatedFileOperation):
            refused.append(_blank_refusal(
                "operação não é SimulatedFileOperation"))
            continue
        if op.kind not in _KINDS:
            shown = redact_text(op.kind)[:80] if isinstance(
                op.kind, str) else f"<{type(op.kind).__name__}>"
            refuse(op, f"tipo de operação não permitido: {shown!r}")
            continue
        if not isinstance(op.content, str):
            refuse(op, "conteúdo deve ser texto")
            continue
        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in op.content):
            refuse(op, "conteúdo deve ser texto UTF-8 válido (sem surrogate)")
            continue
        if op.kind == "delete" and op.content:
            refuse(op, "delete não aceita conteúdo")
            continue
        size = len(op.content_bytes())
        total += size
        if size > max_content:
            refuse(op, f"conteúdo acima do teto de {max_content} bytes")
            continue
        path = op.path
        if not isinstance(path, str) or not path.strip() \
                or len(path) > 500 or "\\" in path \
                or any(ord(ch) < 32 or ord(ch) == 127
                       or 0xD800 <= ord(ch) <= 0xDFFF for ch in path):
            refuse(op, "caminho inválido")
            continue
        if PurePosixPath(path).is_absolute() \
                or PureWindowsPath(path).is_absolute() \
                or PureWindowsPath(path).drive:
            refuse(op, "caminho absoluto: escrita fora da cópia recusada")
            continue
        parts = PurePosixPath(path).parts
        if not parts or any(part in ("", ".", "..") for part in parts):
            refuse(op, "caminho escapa da cópia ('..'/'.') recusado")
            continue
        relative = "/".join(parts)
        if relative in seen:
            refuse(op, "caminho duplicado no plano")
            continue
        seen.add(relative)
        if any(len(part.encode("utf-8")) > 255 for part in parts):
            # Componente acima do NAME_MAX: o SO recusaria no meio da
            # aplicação (e resolve()/exists() vazam OSError cru aqui).
            refuse(op, "componente de caminho acima de 255 bytes")
            continue
        if len(parts) > limits.max_depth + 1:
            refuse(op, "caminho profundo demais p/ a evidência "
                       "(snapshot truncaria; escrita invisível ao diff)")
            continue
        if any(part.casefold() in ignore_dirs for part in parts[:-1]):
            refuse(op, "pasta ignorada pela evidência (.git/build/cache): "
                       "escrita invisível ao diff recusada")
            continue
        if any(fnmatch.fnmatchcase(parts[-1], pattern)
               for pattern in ignore_patterns):
            refuse(op, "arquivo ignorado pela evidência: escrita invisível "
                       "ao diff recusada")
            continue
        if _is_sensitive_name(parts[-1]):
            refuse(op, "arquivo sensível (.env/chave/credencial) recusado")
            continue
        # Conflito dentro do próprio plano é conhecível antes de
        # aplicar: arquivo criado pelo plano não pode ser ancestral de
        # outra operação, nem pasta criada por ele pode virar alvo.
        prefixes = ["/".join(parts[:i]) for i in range(1, len(parts))]
        if any(prefix in planned_files for prefix in prefixes):
            refuse(op, "ancestral é arquivo criado pelo próprio plano")
            continue
        if relative in planned_dirs:
            refuse(op, "alvo é pasta criada pelo próprio plano")
            continue
        # Ancestral existente tem de ser pasta real: symlink p/ fora (ou
        # arquivo no meio do caminho) escaparia/quebraria o confinamento.
        # Sonda de FS que falha vira recusa, nunca OSError cru.
        try:
            cursor = workdir
            escaped = False
            for part in parts[:-1]:
                cursor = cursor / part
                if cursor.is_symlink():
                    refuse(op, "pasta ancestral é symlink: escrita fora da "
                               "cópia recusada")
                    escaped = True
                    break
                if cursor.exists() and not cursor.is_dir():
                    refuse(op, "pasta ancestral não é diretório")
                    escaped = True
                    break
            if escaped:
                continue
            target = workdir.joinpath(*parts)
            if target.is_symlink():
                refuse(op, "alvo é symlink: escrita fora da cópia recusada")
                continue
            if not target.resolve().is_relative_to(workdir):
                refuse(op, "alvo resolve para fora da cópia recusada")
                continue
            if target.exists():
                info = target.lstat()
                if not stat.S_ISREG(info.st_mode):
                    refuse(op, "alvo não é arquivo regular")
                    continue
                if op.kind == "write" and info.st_nlink > 1:
                    # Truncar hardlink escreve no inode compartilhado,
                    # que pode ser arquivo fora da cópia.
                    refuse(op, "alvo é hardlink: escrita atravessaria "
                               "para fora da cópia recusada")
                    continue
            elif op.kind == "delete":
                refuse(op, "delete de arquivo inexistente na cópia")
                continue
        except (OSError, ValueError):
            refuse(op, "caminho não verificável na cópia")
            continue
        if op.kind == "write":
            planned_files.add(relative)
            planned_dirs.update(prefixes)
    if total > max_total:
        refused.append(RefusedOperation(
            {"kind": "?", "path": "?", "content_sha256": None,
             "content_bytes": total},
            f"conteúdo total acima do teto de {max_total} bytes"))
    return refused


class SimulatedWorkspaceExecutor:
    """Executor mock que só escreve/apaga dentro do workdir (a cópia).

    Custo zero, sem subprocesso, sem rede.  Exige
    ``SimulatedExecutionRequest`` com o mesmo plano: sem o plano no
    payload, a aprovação não vincula o que seria aplicado.
    """

    name = "mock-workspace"
    cost_mode = CostMode.ZERO

    def __init__(self, operations: tuple[SimulatedFileOperation, ...],
                 limits: WorkspaceLimits | None = None):
        self.operations = operations
        self._limits = limits
        self.calls: list[ExecutionRequest] = []
        self.applied: tuple[dict, ...] = ()
        self.refused: tuple[RefusedOperation, ...] = ()
        self.diff: WorkspaceDiff | None = None
        self.before: WorkspaceSnapshot | None = None
        self.after: WorkspaceSnapshot | None = None

    def available(self) -> bool:
        return True

    def execute(self, request: ExecutionRequest) -> ExecutionResult:
        request.validate()
        self.calls.append(request)
        self.applied, self.refused, self.diff = (), (), None
        started_at, start = _now(), time.monotonic()
        workdir = Path(request.workdir).resolve()

        def finish(status: ExecutionStatus, error: str,
                   stdout: str = "") -> ExecutionResult:
            self.after = snapshot_workspace(workdir, self._limits)
            self.diff = diff_snapshots(self.before, self.after)
            evidence = ExecutionEvidence(
                executor=self.name, command=("mock-workspace",),
                exit_code=0 if status is ExecutionStatus.SUCCESS else None,
                stdout_tail=redact_text(stdout)[-4000:], stderr_tail="",
                started_at=started_at, finished_at=_now(),
                duration_ms=int((time.monotonic() - start) * 1000),
                timed_out=False, cost_usd=0.0, cost_source="zero",
                files_changed=self.diff.changed_paths[:1000],
                files_changed_known=not self.diff.incomplete
                and len(self.diff.changed_paths) <= 1000)
            return ExecutionResult(status, evidence, error)

        self.before = snapshot_workspace(workdir, self._limits)
        if not isinstance(request, SimulatedExecutionRequest) \
                or request.operations != self.operations:
            self.refused = (RefusedOperation(
                {"kind": "?", "path": "?", "content_sha256": None,
                 "content_bytes": 0},
                "plano não vinculado à aprovação (request sem o plano "
                "exato do executor); nada aplicado"),)
            return finish(ExecutionStatus.BLOCKED_POLICY,
                          "Plano simulado não vinculado à aprovação; "
                          "nada foi aplicado.")
        refused = _validate_plan(self.operations, workdir, self._limits)
        if refused:
            self.refused = tuple(refused)
            return finish(
                ExecutionStatus.BLOCKED_POLICY,
                f"{len(refused)} operação(ões) recusada(s) antes de "
                "aplicar; plano atômico, nada foi aplicado na cópia.")
        # Backup em memória (tetos pequenos) p/ rollback se a E/S falhar
        # no meio: operação simulada nunca deixa a cópia pela metade.
        backups: dict[str, bytes | None] = {}
        created_dirs: list[Path] = []
        try:
            for op in self.operations:
                target = workdir.joinpath(*PurePosixPath(op.path).parts)
                backups[op.path] = target.read_bytes() \
                    if target.exists() else None
            for op in self.operations:
                target = workdir.joinpath(*PurePosixPath(op.path).parts)
                if op.kind == "write":
                    missing = []
                    cursor = target.parent
                    while not cursor.exists():
                        missing.append(cursor)
                        cursor = cursor.parent
                    target.parent.mkdir(parents=True, exist_ok=True)
                    created_dirs.extend(missing)
                    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC \
                        | getattr(os, "O_NOFOLLOW", 0)
                    with os.fdopen(os.open(target, flags, 0o644), "wb") as fh:
                        fh.write(op.content_bytes())
                else:
                    target.unlink()
        except OSError as exc:
            for op in self.operations:
                target = workdir.joinpath(*PurePosixPath(op.path).parts)
                prior = backups.get(op.path)
                try:
                    if prior is None:
                        target.unlink(missing_ok=True)
                    else:
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_bytes(prior)
                except OSError:
                    pass
            for directory in sorted(created_dirs,
                                    key=lambda p: len(p.parts), reverse=True):
                try:
                    directory.rmdir()
                except OSError:
                    pass
            self.refused = (RefusedOperation(
                {"kind": "?", "path": "?", "content_sha256": None,
                 "content_bytes": 0},
                f"falha de E/S ({type(exc).__name__}); rollback aplicado"),)
            return finish(ExecutionStatus.FAILED,
                          "Falha de E/S na cópia; rollback aplicado, "
                          "nada ficou pela metade.")
        self.applied = tuple(op.to_evidence() for op in self.operations)
        return finish(
            ExecutionStatus.SUCCESS,
            "", stdout=f"simulado: {len(self.applied)} operação(ões) "
                       "aplicada(s) só na cópia isolada")


@dataclass
class SimulatedOperationReport:
    """Evidência completa da operação simulada (JSON, sem conteúdo)."""

    status: str
    result: ExecutionResult
    plan_sha256: str
    applied: tuple[dict, ...] = ()
    refused: tuple[RefusedOperation, ...] = ()
    copy_diff: WorkspaceDiff | None = None
    origin_diff: WorkspaceDiff | None = None
    origin_unchanged_verified: bool = False
    excluded_from_copy: tuple[str, ...] = ()
    approval_simulated: bool = False

    def to_dict(self) -> dict:
        return {
            "simulado": True,
            "autonomia_real": False,
            "comando_arbitrario_executado": False,
            "rede": False,
            "custo_usd": 0,
            "aprovacao_simulada_local": self.approval_simulated,
            "status": self.status,
            "plan_sha256": self.plan_sha256,
            "resultado": self.result.to_dict(),
            "operacoes_aplicadas": list(self.applied),
            "operacoes_recusadas": [r.to_dict() for r in self.refused],
            "diff_copia": self.copy_diff.to_dict() if self.copy_diff else None,
            "diff_origem": self.origin_diff.to_dict()
            if self.origin_diff else None,
            "origem_inalterada_verificada": self.origin_unchanged_verified,
            "excluidos_da_copia": list(self.excluded_from_copy),
        }


class SimulatedIsolatedOperation:
    """Sessão: cópia isolada viva entre pedir aprovação e executar.

    A cópia temporária precisa existir nos dois momentos (o workdir entra
    no payload aprovado), então a sessão segura o ``IsolatedWorkspace``
    aberto: ``run(store)`` sem aprovação devolve ``waiting_approval`` sem
    escrever nada; depois da decisão, ``run(store)`` de novo consome a
    aprovação e aplica o plano só na cópia.  Na saída do ``with`` a cópia
    é removida — fica a evidência (diff/hashes), não os arquivos.
    """

    def __init__(self, source, *, task_id: int, instruction: str,
                 operations: tuple[SimulatedFileOperation, ...],
                 approval_action: str = "execute-simulated",
                 limits: WorkspaceLimits | None = None):
        self._source = source
        self._limits = limits
        self.executor = SimulatedWorkspaceExecutor(operations, limits)
        self._task_id = task_id
        self._instruction = instruction
        self._approval_action = approval_action
        self._workspace: IsolatedWorkspace | None = None
        self._origin_before: WorkspaceSnapshot | None = None
        self.request: SimulatedExecutionRequest | None = None
        self.result: ExecutionResult | None = None

    def __enter__(self) -> "SimulatedIsolatedOperation":
        self._origin_before = snapshot_workspace(self._source, self._limits)
        self._workspace = IsolatedWorkspace(self._source, self._limits)
        self._workspace.__enter__()
        self.request = SimulatedExecutionRequest(
            task_id=self._task_id, instruction=self._instruction,
            workdir=self._workspace.path, requires_approval=True,
            approval_action=self._approval_action,
            operations=self.executor.operations)
        return self

    @property
    def copy_path(self) -> str:
        if self._workspace is None:
            raise ValueError("sessão fora do bloco with")
        return self._workspace.path

    def run(self, store) -> ExecutionResult:
        if self.request is None:
            raise ValueError("sessão fora do bloco with")
        self.result = run_gated(store, self.executor, self.request)
        return self.result

    def report(self, *, approval_simulated: bool = False
               ) -> SimulatedOperationReport:
        if self._workspace is None or self._origin_before is None \
                or self.result is None:
            raise ValueError("report exige sessão aberta e run() executado")
        origin_diff = diff_snapshots(
            self._origin_before,
            snapshot_workspace(self._source, self._limits))
        copy_diff = self.executor.diff
        if copy_diff is None:
            # waiting_approval: executor nem foi chamado; diff da cópia
            # contra o início dela prova que nada foi escrito.
            copy_diff = self._workspace.diff()
        origin_unchanged = not origin_diff.incomplete and not (
            origin_diff.created or origin_diff.modified
            or origin_diff.removed)
        return SimulatedOperationReport(
            status=self.result.status.value, result=self.result,
            plan_sha256=plan_sha256(self.executor.operations),
            applied=self.executor.applied, refused=self.executor.refused,
            copy_diff=copy_diff, origin_diff=origin_diff,
            origin_unchanged_verified=origin_unchanged,
            excluded_from_copy=self._workspace.copy.excluded
            if self._workspace.copy else (),
            approval_simulated=approval_simulated)

    def __exit__(self, *exc) -> None:
        if self._workspace is not None:
            self._workspace.__exit__(*exc)
            self._workspace = None


def run_simulated_operation(store, source, *, task_id: int,
                            instruction: str,
                            operations: tuple[SimulatedFileOperation, ...],
                            approval_action: str = "execute-simulated",
                            limits: WorkspaceLimits | None = None
                            ) -> SimulatedOperationReport:
    """Ponta a ponta com aprovação SIMULADA local (não é autorização humana).

    Sem aprovação nada executa (``waiting_approval`` conferido), a decisão
    fictícia ``simulacao-local`` aprova, a execução consome a aprovação
    uma única vez e o relatório traz diff da cópia + prova da origem.
    """
    with SimulatedIsolatedOperation(
            source, task_id=task_id, instruction=instruction,
            operations=operations, approval_action=approval_action,
            limits=limits) as session:
        waiting = session.run(store)
        if waiting.status is not ExecutionStatus.WAITING_APPROVAL:
            return session.report(approval_simulated=True)
        pending = [a for a in store.list_approvals()
                   if a.task_id == task_id
                   and a.action == approval_action
                   and a.status.value == "pending"]
        if not pending:
            raise ValueError("aprovação pendente da simulação não encontrada")
        store.decide_approval(pending[-1].id, "approve",
                              decided_by="simulacao-local",
                              reason="operação simulada local, custo 0")
        session.run(store)
        return session.report(approval_simulated=True)
