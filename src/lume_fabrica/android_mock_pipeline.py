"""Pipeline Android MOCK fiel com evidência (custo 0, sem rede/SDK).

Reproduz as *etapas* de um build Android sem compilar nada: preparar
workspace isolado, aplicar plano aprovado, "compilar" simulado gerando
artefato placeholder claramente rotulado SIMULADO (hash/tamanho na
evidência), coletar log redigido e registrar resultado estruturado.

Regras duras:

* nenhum comando é executado (sem Gradle/SDK/subprocesso/rede) — a spec
  é dado declarativo e entra no payload da aprovação por hash SHA-256:
  aprovar uma spec não autoriza outra, aprovação de uso único;
* o artefato NUNCA é APK/AAB: nome ``*-SIMULADO.txt`` fora de pasta
  ignorada pela evidência, conteúdo com aviso explícito, e spec que
  peça declarar APK real é recusada antes de aplicar qualquer coisa;
* plano inválido/fora da cópia (reusa a validação da operação simulada),
  colisão com o caminho do artefato ou artefato preexistente na cópia
  recusam o pipeline inteiro (atômico, nada aplicado) com registro;
* falha simulada injetável por etapa (``fail_at``) ou falha de E/S
  desfaz plano + artefato (rollback) e o diff final prova a cópia
  idêntica ao início; origem nunca é alterada (snapshot antes/depois);
* tetos: plano (100 operações/1 MiB/4 MiB, da operação simulada),
  artefato 64 KiB, log coletado 8.000 caracteres redigido com marca de
  truncamento; conteúdo de arquivo nunca entra na evidência, só
  hash/tamanho e caminho redigido.

Limite honesto: isto é SIMULAÇÃO de pipeline, não compilação Android —
não prova que o projeto compila, não gera APK instalável, não executa
Gradle/testes e não publica nada. Compilação real continua exigindo
SDK/executor aprovado e autorização de Welington.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath

from .executors import (
    CostMode, ExecutionEvidence, ExecutionRequest, ExecutionResult,
    ExecutionStatus, run_gated)
from .security import redact_text
from .simulated_operation import (
    RefusedOperation, SimulatedFileOperation, _canonical_value,
    _validate_plan, plan_sha256)
from .workspace_evidence import (
    IsolatedWorkspace, WorkspaceDiff, WorkspaceLimits, WorkspaceSnapshot,
    diff_snapshots, snapshot_workspace)

STAGES = ("preparar_workspace", "aplicar_plano", "compilar_simulado",
          "coletar_log", "registrar_resultado")
ARTIFACT_DIR = "artefatos-simulados"
MAX_ARTIFACT_BYTES = 64 * 1024
MAX_LOG_CHARS = 8000
MAX_LOG_LINES = 20
MAX_LOG_LINE_CHARS = 500
_APP_SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,39}\Z")


def _now() -> str:
    return datetime.now(UTC).isoformat()


@dataclass(frozen=True)
class AndroidMockPipelineSpec:
    """Spec declarativa do pipeline mock (dado, nunca comando)."""

    operations: tuple[SimulatedFileOperation, ...] = ()
    app_name: str = "app-ficticio"
    variant: str = "debug"
    fail_at: str | None = None          # etapa com falha SIMULADA injetada
    extra_log_lines: tuple[str, ...] = ()
    declare_real_apk: bool = False      # True = recusa explícita

    @property
    def artifact_path(self) -> str:
        return f"{ARTIFACT_DIR}/{self.app_name}-{self.variant}-SIMULADO.txt"

    def sha256(self) -> str:
        # Total sobre spec malformada (bytes/surrogate/tipo errado):
        # hash p/ aprovação nunca explode antes da recusa registrada.
        # Spec legítima mantém exatamente o hash histórico.
        def value(item):
            if item is None or isinstance(item, (bool, int)):
                return item
            if isinstance(item, float) and item == item \
                    and abs(item) != float("inf"):
                return item
            return _canonical_value(item)

        canonical = json.dumps({
            "plan_sha256": plan_sha256(self.operations),
            "app_name": value(self.app_name),
            "variant": value(self.variant),
            "fail_at": value(self.fail_at),
            "extra_log_sha256": [hashlib.sha256(
                line.encode("utf-8", "surrogatepass")).hexdigest()
                if isinstance(line, str) else "?"
                for line in self.extra_log_lines]
            if isinstance(self.extra_log_lines, tuple) else "?",
            "declare_real_apk": value(self.declare_real_apk),
        }, sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(
            canonical.encode("utf-8", "surrogatepass")).hexdigest()


@dataclass(frozen=True)
class AndroidMockExecutionRequest(ExecutionRequest):
    """ExecutionRequest cujo payload de aprovação inclui a spec exata."""

    spec: AndroidMockPipelineSpec = field(
        default_factory=AndroidMockPipelineSpec)

    def approval_payload(self) -> dict:
        return {**super().approval_payload(),
                "android_mock_pipeline_sha256": self.spec.sha256(),
                "android_mock_artifact": self.spec.artifact_path[:512],
                "android_mock_apk_real": False}


@dataclass
class StageRecord:
    name: str
    status: str = "pendente"            # ok | falhou | recusado | nao_executado
    detail: str = ""

    def to_dict(self) -> dict:
        return {"etapa": self.name, "status": self.status,
                "detalhe": redact_text(self.detail)[:500]}


def _validate_spec(spec: AndroidMockPipelineSpec, workdir: Path,
                   limits: WorkspaceLimits | None = None
                   ) -> list[RefusedOperation]:
    refused: list[RefusedOperation] = []

    def refuse(reason: str) -> None:
        refused.append(RefusedOperation(
            {"kind": "pipeline",
             "path": redact_text(spec.artifact_path)[:512]
             if isinstance(spec.app_name, str) else "?",
             "content_sha256": None, "content_bytes": 0}, reason))

    if spec.declare_real_apk is not False:
        refuse("recusa declarar APK real: pipeline mock só gera artefato "
               "placeholder rotulado SIMULADO")
    if not isinstance(spec.app_name, str) \
            or not _APP_SLUG.fullmatch(spec.app_name):
        refuse("app_name deve ser slug [a-z0-9-] de até 40 caracteres")
    if spec.variant != "debug":
        refuse("variant simulada só aceita 'debug' (release real exige "
               "compilação e autorização próprias)")
    if spec.fail_at is not None and spec.fail_at not in STAGES:
        shown = redact_text(spec.fail_at)[:80] if isinstance(
            spec.fail_at, str) else f"<{type(spec.fail_at).__name__}>"
        refuse(f"fail_at fora das etapas conhecidas: {shown!r}")
    if not isinstance(spec.extra_log_lines, tuple) \
            or len(spec.extra_log_lines) > MAX_LOG_LINES \
            or any(not isinstance(line, str)
                   or len(line) > MAX_LOG_LINE_CHARS
                   for line in spec.extra_log_lines):
        refuse(f"extra_log_lines: até {MAX_LOG_LINES} linhas de texto de "
               f"até {MAX_LOG_LINE_CHARS} caracteres")
    refused.extend(_validate_plan(spec.operations, workdir, limits))
    if isinstance(spec.app_name, str) and _APP_SLUG.fullmatch(spec.app_name) \
            and isinstance(workdir, Path):
        artifact = workdir.joinpath(*PurePosixPath(spec.artifact_path).parts)
        # Colisão pelo caminho NORMALIZADO: "./artefatos-simulados/..."
        # e "artefatos-simulados//..." são o mesmo arquivo do artefato;
        # e arquivo do plano na pasta do artefato bloquearia a etapa.
        planned = []
        if isinstance(spec.operations, tuple):
            for op in spec.operations:
                if isinstance(op, SimulatedFileOperation) \
                        and isinstance(op.path, str):
                    planned.append("/".join(PurePosixPath(op.path).parts))
        if spec.artifact_path in planned:
            refuse("plano escreve no caminho do artefato simulado: colisão "
                   "recusada")
        if ARTIFACT_DIR in planned:
            refuse("plano cria arquivo na pasta do artefato simulado: "
                   "colisão recusada")
        try:
            if artifact.is_symlink() or artifact.exists():
                refuse("artefato simulado já existe na cópia: sobrescrita "
                       "recusada")
            parent = artifact.parent
            if parent.is_symlink() \
                    or (parent.exists() and not parent.is_dir()):
                refuse("pasta do artefato não é diretório real da cópia")
        except (OSError, ValueError):
            refuse("caminho do artefato simulado não verificável")
    return refused


def _artifact_content(spec: AndroidMockPipelineSpec) -> bytes:
    """Placeholder determinístico (sem carimbo): mesmo plano, mesmo hash."""
    lines = [
        "ARTEFATO SIMULADO - NAO E APK, NAO E AAB, NAO INSTALAVEL",
        "Pipeline Android MOCK da Lume-Fabrica: nenhum Gradle/SDK foi "
        "executado e nenhum Android foi compilado.",
        f"app: {spec.app_name}",
        f"variant: {spec.variant} (simulada)",
        f"plan_sha256: {plan_sha256(spec.operations)}",
        f"pipeline_sha256: {spec.sha256()}",
        "arquivos do plano aprovado (hash/tamanho, sem conteudo):",
    ]
    for op in spec.operations:
        evidence = op.to_evidence()
        lines.append(
            f"- {evidence['kind']} {evidence['path']} "
            f"sha256={evidence['content_sha256']} "
            f"bytes={evidence['content_bytes']}")
    return ("\n".join(lines) + "\n").encode()


class _SimulatedStageFailure(Exception):
    pass


class AndroidMockPipelineExecutor:
    """Executor mock do pipeline: só escreve dentro da cópia isolada."""

    name = "mock-android-pipeline"
    cost_mode = CostMode.ZERO

    def __init__(self, spec: AndroidMockPipelineSpec,
                 limits: WorkspaceLimits | None = None):
        self.spec = spec
        self._limits = limits
        self.calls: list[ExecutionRequest] = []
        self.stages: tuple[StageRecord, ...] = ()
        self.applied: tuple[dict, ...] = ()
        self.refused: tuple[RefusedOperation, ...] = ()
        self.artifact: dict | None = None
        self.log_redacted: str = ""
        self.log_truncated: bool = False
        self.rollback_applied: bool = False
        self.rollback_verified: bool = False
        self.diff: WorkspaceDiff | None = None
        self.before: WorkspaceSnapshot | None = None
        self.after: WorkspaceSnapshot | None = None

    def available(self) -> bool:
        return True

    def execute(self, request: ExecutionRequest) -> ExecutionResult:
        request.validate()
        self.calls.append(request)
        self.applied, self.refused, self.artifact = (), (), None
        self.log_redacted, self.log_truncated = "", False
        self.rollback_applied = self.rollback_verified = False
        self.diff = None
        stages = [StageRecord(name) for name in STAGES]
        self.stages = tuple(stages)
        log_lines: list[str] = []
        started_at, start = _now(), time.monotonic()
        workdir = Path(request.workdir).resolve()

        def finish(status: ExecutionStatus, error: str) -> ExecutionResult:
            self.after = snapshot_workspace(workdir, self._limits)
            self.diff = diff_snapshots(self.before, self.after)
            if self.rollback_applied:
                self.rollback_verified = not self.diff.incomplete and not (
                    self.diff.created or self.diff.modified
                    or self.diff.removed)
            evidence = ExecutionEvidence(
                executor=self.name, command=("mock-android-pipeline",),
                exit_code=0 if status is ExecutionStatus.SUCCESS else None,
                stdout_tail=self.log_redacted[-4000:], stderr_tail="",
                started_at=started_at, finished_at=_now(),
                duration_ms=int((time.monotonic() - start) * 1000),
                timed_out=False, cost_usd=0.0, cost_source="zero",
                files_changed=self.diff.changed_paths[:1000],
                files_changed_known=not self.diff.incomplete
                and len(self.diff.changed_paths) <= 1000)
            return ExecutionResult(status, evidence, error)

        def collect_log() -> None:
            raw = "\n".join(log_lines)
            redacted = redact_text(raw)
            self.log_truncated = len(redacted) > MAX_LOG_CHARS
            self.log_redacted = redacted[:MAX_LOG_CHARS] + (
                "\n[log truncado no teto]" if self.log_truncated else "")

        self.before = snapshot_workspace(workdir, self._limits)
        if not isinstance(request, AndroidMockExecutionRequest) \
                or request.spec != self.spec:
            self.refused = (RefusedOperation(
                {"kind": "pipeline", "path": "?", "content_sha256": None,
                 "content_bytes": 0},
                "spec não vinculada à aprovação (request sem a spec exata "
                "do executor); nada aplicado"),)
            stages[0].status = "recusado"
            for stage in stages[1:]:
                stage.status = "nao_executado"
            return finish(ExecutionStatus.BLOCKED_POLICY,
                          "Spec do pipeline mock não vinculada à aprovação; "
                          "nada foi aplicado.")

        backups: dict[str, bytes | None] = {}
        created_dirs: list[Path] = []
        artifact_target = workdir.joinpath(
            *PurePosixPath(self.spec.artifact_path).parts) \
            if isinstance(self.spec.app_name, str) \
            and _APP_SLUG.fullmatch(self.spec.app_name) else None

        def rollback() -> None:
            self.rollback_applied = True
            if artifact_target is not None:
                artifact_target.unlink(missing_ok=True)
            for op in self.spec.operations:
                if not isinstance(op, SimulatedFileOperation):
                    continue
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

        def run_stage(index: int, detail: str, body) -> None:
            stage = stages[index]
            log_lines.append(f"[{stage.name}] inicio (simulado)")
            try:
                body()
                if self.spec.fail_at == stage.name:
                    raise _SimulatedStageFailure(stage.name)
            except _SimulatedStageFailure:
                stage.status = "falhou"
                stage.detail = "falha SIMULADA injetada nesta etapa"
                log_lines.append(f"[{stage.name}] FALHA SIMULADA injetada")
                raise
            stage.status = "ok"
            stage.detail = detail
            log_lines.append(f"[{stage.name}] ok - {detail}")

        def prepare() -> None:
            refused = _validate_spec(self.spec, workdir, self._limits)
            if refused:
                self.refused = tuple(refused)
                raise _RefusedPipeline
            for op in self.spec.operations:
                target = workdir.joinpath(*PurePosixPath(op.path).parts)
                backups[op.path] = target.read_bytes() \
                    if target.exists() else None

        def apply_plan() -> None:
            for op in self.spec.operations:
                target = workdir.joinpath(*PurePosixPath(op.path).parts)
                if op.kind == "write":
                    missing, cursor = [], target.parent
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
            self.applied = tuple(
                op.to_evidence() for op in self.spec.operations)

        def compile_simulated() -> None:
            content = _artifact_content(self.spec)
            if len(content) > MAX_ARTIFACT_BYTES:
                raise _SimulatedStageFailure("artefato acima do teto")
            parent = artifact_target.parent
            if not parent.exists():
                created_dirs.append(parent)
                parent.mkdir(parents=True)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL \
                | getattr(os, "O_NOFOLLOW", 0)
            with os.fdopen(os.open(artifact_target, flags, 0o644), "wb") as fh:
                fh.write(content)
            digest = hashlib.sha256(artifact_target.read_bytes()).hexdigest()
            if digest != hashlib.sha256(content).hexdigest():
                raise _SimulatedStageFailure("hash do artefato divergiu")
            self.artifact = {
                "path": self.spec.artifact_path, "sha256": digest,
                "bytes": len(content), "rotulo": "SIMULADO",
                "eh_apk": False, "instalavel": False}

        def collect() -> None:
            log_lines.extend(self.spec.extra_log_lines)
            log_lines.append(
                "compilacao Android real: NAO executada (mock)")
            collect_log()

        bodies = [
            (prepare, "workspace isolado conferido, spec/plano válidos"),
            (apply_plan, f"{len(self.spec.operations) if isinstance(self.spec.operations, tuple) else 0} operação(ões) do "
                         "plano aplicada(s) só na cópia"),
            (compile_simulated, "artefato placeholder SIMULADO gerado "
                                "(não é APK)"),
            (collect, "log coletado e redigido"),
            (lambda: None, "resultado estruturado registrado na evidência"),
        ]
        try:
            for index, (body, detail) in enumerate(bodies):
                run_stage(index, detail, body)
        except _RefusedPipeline:
            stages[0].status = "recusado"
            stages[0].detail = (f"{len(self.refused)} recusa(s) antes de "
                                "aplicar; pipeline atômico")
            for stage in stages[1:]:
                stage.status = "nao_executado"
            collect_log()
            return finish(
                ExecutionStatus.BLOCKED_POLICY,
                f"{len(self.refused)} recusa(s) antes de aplicar; "
                "pipeline atômico, nada foi aplicado na cópia.")
        except (_SimulatedStageFailure, OSError) as exc:
            failed = next((s for s in stages if s.status == "falhou"), None)
            if failed is None:      # falha de E/S fora da injeção
                current = next(s for s in stages if s.status == "pendente")
                current.status = "falhou"
                current.detail = f"falha de E/S ({type(exc).__name__})"
                log_lines.append(f"[{current.name}] falha de E/S")
            for stage in stages:
                if stage.status == "pendente":
                    stage.status = "nao_executado"
            rollback()
            self.applied, self.artifact = (), None
            log_lines.append("[rollback] plano e artefato desfeitos na cópia")
            collect_log()
            return finish(
                ExecutionStatus.FAILED,
                "Pipeline mock falhou (simulado/E-S); rollback aplicado, "
                "cópia restaurada e nenhum artefato ficou.")
        collect_log()
        return finish(ExecutionStatus.SUCCESS, "")


class _RefusedPipeline(Exception):
    pass


@dataclass
class AndroidMockPipelineReport:
    """Evidência completa do pipeline mock (JSON, sem conteúdo)."""

    status: str
    result: ExecutionResult
    spec: AndroidMockPipelineSpec
    stages: tuple[StageRecord, ...] = ()
    applied: tuple[dict, ...] = ()
    refused: tuple[RefusedOperation, ...] = ()
    artifact: dict | None = None
    log_redacted: str = ""
    log_truncated: bool = False
    rollback_applied: bool = False
    rollback_verified: bool = False
    copy_diff: WorkspaceDiff | None = None
    origin_diff: WorkspaceDiff | None = None
    origin_unchanged_verified: bool = False
    excluded_from_copy: tuple[str, ...] = ()
    approval_simulated: bool = False

    def to_dict(self) -> dict:
        return {
            "simulado": True,
            "autonomia_real": False,
            "android_compilado": False,
            "apk_real": False,
            "gradle_executado": False,
            "comando_arbitrario_executado": False,
            "rede": False,
            "custo_usd": 0,
            "aprovacao_simulada_local": self.approval_simulated,
            "status": self.status,
            "pipeline_sha256": self.spec.sha256(),
            "plan_sha256": plan_sha256(self.spec.operations)
            if isinstance(self.spec.operations, tuple) else None,
            "etapas": [stage.to_dict() for stage in self.stages],
            "artefato": self.artifact,
            "log_redigido": self.log_redacted,
            "log_truncado": self.log_truncated,
            "rollback": {"aplicado": self.rollback_applied,
                         "verificado": self.rollback_verified},
            "resultado": self.result.to_dict(),
            "operacoes_aplicadas": list(self.applied),
            "operacoes_recusadas": [r.to_dict() for r in self.refused],
            "diff_copia": self.copy_diff.to_dict() if self.copy_diff else None,
            "diff_origem": self.origin_diff.to_dict()
            if self.origin_diff else None,
            "origem_inalterada_verificada": self.origin_unchanged_verified,
            "excluidos_da_copia": list(self.excluded_from_copy),
        }


class AndroidMockPipelineSession:
    """Sessão: cópia isolada viva entre pedir aprovação e executar."""

    def __init__(self, source, *, task_id: int, instruction: str,
                 spec: AndroidMockPipelineSpec,
                 approval_action: str = "execute-android-mock-pipeline",
                 limits: WorkspaceLimits | None = None):
        self._source = source
        self._limits = limits
        self.executor = AndroidMockPipelineExecutor(spec, limits)
        self._task_id = task_id
        self._instruction = instruction
        self._approval_action = approval_action
        self._workspace: IsolatedWorkspace | None = None
        self._origin_before: WorkspaceSnapshot | None = None
        self.request: AndroidMockExecutionRequest | None = None
        self.result: ExecutionResult | None = None

    def __enter__(self) -> "AndroidMockPipelineSession":
        self._origin_before = snapshot_workspace(self._source, self._limits)
        self._workspace = IsolatedWorkspace(self._source, self._limits)
        self._workspace.__enter__()
        self.request = AndroidMockExecutionRequest(
            task_id=self._task_id, instruction=self._instruction,
            workdir=self._workspace.path, requires_approval=True,
            approval_action=self._approval_action, spec=self.executor.spec)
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
               ) -> AndroidMockPipelineReport:
        if self._workspace is None or self._origin_before is None \
                or self.result is None:
            raise ValueError("report exige sessão aberta e run() executado")
        origin_diff = diff_snapshots(
            self._origin_before,
            snapshot_workspace(self._source, self._limits))
        copy_diff = self.executor.diff
        if copy_diff is None:
            copy_diff = self._workspace.diff()
        origin_unchanged = not origin_diff.incomplete and not (
            origin_diff.created or origin_diff.modified
            or origin_diff.removed)
        return AndroidMockPipelineReport(
            status=self.result.status.value, result=self.result,
            spec=self.executor.spec, stages=self.executor.stages,
            applied=self.executor.applied, refused=self.executor.refused,
            artifact=self.executor.artifact,
            log_redacted=self.executor.log_redacted,
            log_truncated=self.executor.log_truncated,
            rollback_applied=self.executor.rollback_applied,
            rollback_verified=self.executor.rollback_verified,
            copy_diff=copy_diff, origin_diff=origin_diff,
            origin_unchanged_verified=origin_unchanged,
            excluded_from_copy=self._workspace.copy.excluded
            if self._workspace.copy else (),
            approval_simulated=approval_simulated)

    def __exit__(self, *exc) -> None:
        if self._workspace is not None:
            self._workspace.__exit__(*exc)
            self._workspace = None


def run_android_mock_pipeline(store, source, *, task_id: int,
                              instruction: str,
                              spec: AndroidMockPipelineSpec,
                              approval_action: str =
                              "execute-android-mock-pipeline",
                              limits: WorkspaceLimits | None = None
                              ) -> AndroidMockPipelineReport:
    """Ponta a ponta com aprovação SIMULADA local (não é autorização humana)."""
    with AndroidMockPipelineSession(
            source, task_id=task_id, instruction=instruction, spec=spec,
            approval_action=approval_action, limits=limits) as session:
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
                              reason="pipeline Android mock local, custo 0")
        session.run(store)
        return session.report(approval_simulated=True)
