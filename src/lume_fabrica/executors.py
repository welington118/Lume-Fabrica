"""ExecutorAdapter contract: mock / aider / opencode.

Design rules (zero-cost, evidence-first, no silent side effects):

* Adapters never use a shell: commands are argv tuples.
* Every execution returns an ``ExecutionResult`` with ``ExecutionEvidence``
  (command redacted, exit code, truncated output, duration, timeout flag,
  changed files, cost).  A result without evidence is a contract violation.
* Cost is explicit: ``cost_usd=None`` means *unknown*, never zero.  With the
  default ``max_cost_usd=0`` an adapter whose cost is unknown/metered is
  blocked *before* spawning anything, unless the caller explicitly sets
  ``allow_unknown_cost=True`` (a human decision, recorded in the request).
* Timeout is mandatory and bounded (1..3600 s).
* Secrets are redacted from captured output before it becomes evidence.
* Nothing here installs tools or publishes anything.  ``aider``/``opencode``
  adapters only build argv and delegate to an injectable ``runner``; when the
  binary is absent they report ``unavailable`` without spawning a process.
  Their CLI flags must be re-verified against the installed version before
  first real use (they were not installed/tested when this contract was made).
"""
from __future__ import annotations

import hashlib
import math
import re
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Callable, Protocol, Sequence

MAX_TIMEOUT_SECONDS = 3600
OUTPUT_TAIL_CHARS = 4000

# Separador de milhar e multiplos valores: "Cost: $1,234.56" valia 1.0 e
# "Cost: $0.10 ... Total: $9.99" valia 0.10 (subtotal) — custo subestimado
# furava o teto. parse_cost usa o MAIOR valor reportado.
_COST_RE = re.compile(
    r"(?i)(?:cost|total)[^\d$]{0,20}\$\s*"
    r"([0-9]{1,3}(?:,[0-9]{3})+(?:\.[0-9]+)?|[0-9]+(?:\.[0-9]+)?)")


def redact(text: str) -> str:
    # Redação central (security.redact_text): mesmos padrões do painel e
    # dos relatórios, incl. credencial em URL e query — uma regra só.
    from .security import redact_text

    return redact_text(text or "")


def _tail(text: str) -> str:
    text = redact(text or "")
    return text[-OUTPUT_TAIL_CHARS:]


def _as_text(value) -> str:
    """Saída de processo/runner injetado pode vir bytes ou tipo errado.

    Bytes inválidos não podem derrubar a evidência com UnicodeDecodeError;
    tipo inesperado vira texto vazio (o exit code continua registrado).
    """
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value if isinstance(value, str) else ""


def _sanitize_files(value) -> tuple[str, ...] | None:
    """files_changed é evidência compartilhável: só tupla/lista de str,
    redigida e com teto. String solta NÃO vira tupla de caracteres."""
    if not isinstance(value, (tuple, list)) or len(value) > 1000:
        return None
    if any(not isinstance(name, str) or len(name) > 500 for name in value):
        return None
    return tuple(redact(name) for name in value)


def _now() -> str:
    return datetime.now(UTC).isoformat()


class ExecutionStatus(StrEnum):
    SUCCESS = "success"
    FAILED = "failed"
    TIMEOUT = "timeout"
    BLOCKED_COST = "blocked_cost"
    BLOCKED_POLICY = "blocked_policy"
    UNAVAILABLE = "unavailable"
    WAITING_APPROVAL = "waiting_approval"


class CostMode(StrEnum):
    ZERO = "zero"          # known to cost nothing (mock, local-only)
    METERED = "metered"    # may charge; cost reported after the run
    UNKNOWN = "unknown"    # cost cannot be known in advance


@dataclass(frozen=True)
class ExecutionRequest:
    task_id: int
    instruction: str
    workdir: str
    timeout_seconds: int = 600
    max_cost_usd: float = 0.0            # zero-cost by default
    allow_unknown_cost: bool = False     # explicit human opt-in only
    model: str = ""
    files: tuple[str, ...] = ()
    requires_approval: bool = True
    approval_action: str = "execute"

    def validate(self) -> None:
        # Tipos estritos: bool e subclasse de int e "false" (str) e truthy —
        # sem isto timeout=True, allow_unknown_cost="false" e custo NaN/inf
        # (NaN<0 e False; inf nunca estoura o teto) passavam na validacao.
        if isinstance(self.task_id, bool) or not isinstance(self.task_id, int) \
                or self.task_id < 1:
            raise ValueError("task_id deve ser inteiro >= 1")
        if not isinstance(self.instruction, str) or not self.instruction.strip():
            raise ValueError("instruction vazia")
        if self.instruction.lstrip().startswith("-"):
            # argv posicional ("opencode run <instr>", "--message <instr>"):
            # instrucao comecando com "-" pode ser lida como flag do CLI.
            raise ValueError("instruction nao pode comecar com '-' (risco de flag)")
        if isinstance(self.timeout_seconds, bool) \
                or not isinstance(self.timeout_seconds, int) \
                or not (1 <= self.timeout_seconds <= MAX_TIMEOUT_SECONDS):
            raise ValueError(f"timeout_seconds fora de 1..{MAX_TIMEOUT_SECONDS}")
        if isinstance(self.max_cost_usd, bool) \
                or not isinstance(self.max_cost_usd, (int, float)) \
                or not math.isfinite(self.max_cost_usd) or self.max_cost_usd < 0:
            raise ValueError("max_cost_usd deve ser numero finito >= 0")
        for flag in ("allow_unknown_cost", "requires_approval"):
            if not isinstance(getattr(self, flag), bool):
                raise ValueError(f"{flag} deve ser bool")
        if not isinstance(self.approval_action, str) \
                or not self.approval_action.strip():
            raise ValueError("approval_action vazia")
        if not isinstance(self.model, str) or self.model.strip() != self.model \
                or self.model.startswith("-"):
            # "--model --yes-always": modelo virando flag do executor.
            raise ValueError(f"model invalido: {self.model!r}")
        if not isinstance(self.workdir, str) or not Path(self.workdir).is_dir():
            raise ValueError(f"workdir inexistente: {self.workdir}")
        workdir_resolved = Path(self.workdir).resolve()
        if not isinstance(self.files, tuple):
            raise ValueError("files deve ser tupla de caminhos relativos")
        for name in self.files:  # no escaping the workdir
            if not isinstance(name, str) or not name.strip() or name == "." \
                    or Path(name).is_absolute() or ".." in Path(name).parts:
                raise ValueError(f"arquivo fora do workdir: {name}")
            if name.startswith("-"):
                # Arquivo "--yes-always" seria lido como flag pelo aider.
                raise ValueError(f"arquivo nao pode comecar com '-': {name}")
            # Symlink (arquivo ou pasta) p/ fora do workdir tambem escapa.
            if not (workdir_resolved / name).resolve().is_relative_to(workdir_resolved):
                raise ValueError(f"arquivo fora do workdir (symlink): {name}")

    def approval_payload(self) -> dict:
        """What an approval is bound to; changing any field voids it."""
        return {
            "instruction_sha256": hashlib.sha256(self.instruction.encode()).hexdigest(),
            "workdir": self.workdir,
            "files": list(self.files),
            "model": self.model,
            "max_cost_usd": self.max_cost_usd,
            "timeout_seconds": self.timeout_seconds,
            # Autorizar custo desconhecido e parte da decisao humana:
            # aprovacao p/ custo zero nao pode ser reusada com este opt-in.
            "allow_unknown_cost": self.allow_unknown_cost,
            "approval_action": self.approval_action,
        }


@dataclass(frozen=True)
class ExecutionEvidence:
    executor: str
    command: tuple[str, ...]          # argv, redacted; () for mock/blocked
    exit_code: int | None
    stdout_tail: str
    stderr_tail: str
    started_at: str
    finished_at: str
    duration_ms: int
    timed_out: bool
    cost_usd: float | None            # None = unknown, never silently zero
    cost_source: str                  # "zero" | "reported" | "unknown" | "not_run"
    files_changed: tuple[str, ...] = ()
    files_changed_known: bool = False

    def to_dict(self) -> dict:
        data = dict(self.__dict__)
        data["command"] = list(self.command)
        data["files_changed"] = list(self.files_changed)
        return data


@dataclass(frozen=True)
class ExecutionResult:
    status: ExecutionStatus
    evidence: ExecutionEvidence
    error: str = ""

    @property
    def ok(self) -> bool:
        return self.status is ExecutionStatus.SUCCESS

    def to_dict(self) -> dict:
        return {"status": self.status.value, "error": self.error,
                "evidence": self.evidence.to_dict()}


class ExecutorAdapter(Protocol):
    name: str
    cost_mode: CostMode

    def available(self) -> bool: ...
    def execute(self, request: ExecutionRequest) -> ExecutionResult: ...


def _blocked(executor: str, status: ExecutionStatus, error: str) -> ExecutionResult:
    now = _now()
    return ExecutionResult(status, ExecutionEvidence(
        executor=executor, command=(), exit_code=None, stdout_tail="",
        stderr_tail="", started_at=now, finished_at=now, duration_ms=0,
        timed_out=False, cost_usd=None, cost_source="not_run"), error)


def cost_gate(adapter: ExecutorAdapter, request: ExecutionRequest) -> ExecutionResult | None:
    """Return a blocked result, or None when execution may proceed."""
    if adapter.cost_mode is CostMode.ZERO:
        return None
    if request.allow_unknown_cost:
        return None
    return _blocked(
        adapter.name, ExecutionStatus.BLOCKED_COST,
        f"Executor '{adapter.name}' tem custo {adapter.cost_mode.value} e o "
        f"limite é US$ {request.max_cost_usd:.2f} sem allow_unknown_cost; "
        "nada foi executado (regra custo zero).")


# ---------------------------------------------------------------- mock -----

@dataclass
class MockOutcome:
    status: ExecutionStatus = ExecutionStatus.SUCCESS
    stdout: str = "mock ok"
    stderr: str = ""
    exit_code: int | None = 0
    cost_usd: float | None = 0.0
    files_changed: tuple[str, ...] = ()


class MockExecutor:
    """Deterministic, subprocess-free executor for tests and dry runs."""

    name = "mock"
    cost_mode = CostMode.ZERO

    def __init__(self, outcomes: Sequence[MockOutcome] | None = None):
        self._outcomes = list(outcomes or [MockOutcome()])
        self.calls: list[ExecutionRequest] = []

    def available(self) -> bool:
        return True

    def execute(self, request: ExecutionRequest) -> ExecutionResult:
        request.validate()
        outcome = self._outcomes[0]
        if outcome.cost_usd is not None and (
                isinstance(outcome.cost_usd, bool)
                or not isinstance(outcome.cost_usd, (int, float))
                or not math.isfinite(outcome.cost_usd) or outcome.cost_usd < 0):
            raise ValueError("MockOutcome.cost_usd deve ser finito >= 0 ou None")
        if outcome.status is ExecutionStatus.SUCCESS \
                and outcome.exit_code not in (0, None):
            raise ValueError("MockOutcome SUCCESS com exit_code != 0 e incoerente")
        if not isinstance(outcome.status, ExecutionStatus):
            raise ValueError("MockOutcome.status deve ser ExecutionStatus")
        if not isinstance(outcome.stdout, str) \
                or not isinstance(outcome.stderr, str):
            raise ValueError("MockOutcome stdout/stderr devem ser str")
        if outcome.exit_code is not None and (
                isinstance(outcome.exit_code, bool)
                or not isinstance(outcome.exit_code, int)):
            raise ValueError("MockOutcome.exit_code deve ser int ou None")
        files_changed = _sanitize_files(outcome.files_changed)
        if files_changed is None:
            raise ValueError("MockOutcome.files_changed deve ser tupla de str")
        self.calls.append(request)
        outcome = self._outcomes.pop(0) if len(self._outcomes) > 1 else self._outcomes[0]
        now = _now()
        timed_out = outcome.status is ExecutionStatus.TIMEOUT
        evidence = ExecutionEvidence(
            executor=self.name, command=("mock",), exit_code=outcome.exit_code,
            stdout_tail=_tail(outcome.stdout), stderr_tail=_tail(outcome.stderr),
            started_at=now, finished_at=now, duration_ms=0, timed_out=timed_out,
            cost_usd=outcome.cost_usd,
            cost_source=("unknown" if outcome.cost_usd is None else
                         "zero" if outcome.cost_usd == 0 else "reported"),
            files_changed=files_changed, files_changed_known=True)
        error = "" if outcome.status is ExecutionStatus.SUCCESS else f"mock: {outcome.status.value}"
        return ExecutionResult(outcome.status, evidence, error)


# ------------------------------------------------------- subprocess base ---

# runner(argv, cwd, timeout) -> CompletedProcess-like (returncode/stdout/stderr)
Runner = Callable[[tuple[str, ...], str, int], "subprocess.CompletedProcess[str]"]


def _default_runner(argv: tuple[str, ...], cwd: str, timeout: int):
    return subprocess.run(argv, cwd=cwd, timeout=timeout, shell=False,
                          capture_output=True, text=True)


class SubprocessExecutor:
    """Shared evidence/timeout/cost handling for external CLI executors."""

    name = "subprocess"
    binary = ""
    cost_mode = CostMode.UNKNOWN

    def __init__(self, *, runner: Runner | None = None,
                 which: Callable[[str], str | None] = shutil.which,
                 changed_files: Callable[[str], tuple[str, ...]] | None = None):
        self._runner = runner or _default_runner
        self._which = which
        self._changed_files = changed_files

    def available(self) -> bool:
        return self._which(self.binary) is not None

    def build_command(self, request: ExecutionRequest) -> tuple[str, ...]:
        raise NotImplementedError

    def parse_cost(self, stdout: str) -> float | None:
        values = []
        for match in _COST_RE.finditer(_as_text(stdout)):
            value = float(match.group(1).replace(",", ""))
            # "Cost: $999...9" (400 dígitos) virava inf na evidência,
            # que nem JSON válido é; custo absurdo = desconhecido, e o
            # execute trata reporte não-finito como acima do limite.
            values.append(value if math.isfinite(value) else math.inf)
        return max(values) if values else None  # nunca subestimar o custo

    def execute(self, request: ExecutionRequest) -> ExecutionResult:
        request.validate()
        blocked = cost_gate(self, request)
        if blocked is not None:
            return blocked
        if not self.available():
            return _blocked(self.name, ExecutionStatus.UNAVAILABLE,
                            f"Binário '{self.binary}' não encontrado; nada foi "
                            "instalado nem executado.")
        argv = self.build_command(request)
        started_at, start = _now(), time.monotonic()
        try:
            proc = self._runner(argv, request.workdir, request.timeout_seconds)
            exit_code = proc.returncode
            if isinstance(exit_code, bool) or not isinstance(exit_code, int):
                exit_code = None  # runner malformado não vira sucesso
            stdout, stderr, timed_out = (
                _as_text(proc.stdout), _as_text(proc.stderr), False)
        except subprocess.TimeoutExpired as exc:
            exit_code, timed_out = None, True
            stdout, stderr = _as_text(exc.stdout), _as_text(exc.stderr)
        except OSError as exc:
            # Binario sumiu/sem permissao entre which() e spawn: vira
            # evidencia FAILED, nao crash sem evidencia.
            exit_code, stdout, timed_out = None, "", False
            stderr = f"{type(exc).__name__}: {exc}"
        duration_ms = int((time.monotonic() - start) * 1000)
        cost = self.parse_cost(stdout)
        files, files_known = (), self._changed_files is not None
        if self._changed_files:
            try:
                sanitized = _sanitize_files(
                    self._changed_files(request.workdir))
            except Exception:
                sanitized = None
            if sanitized is None:
                # Execucao ja ocorreu: nao perder a evidencia por falha
                # da coleta; apenas marcar arquivos como desconhecidos.
                files, files_known = (), False
            else:
                files = sanitized
        cost_reported = cost
        if cost is not None and not math.isfinite(cost):
            cost = None  # evidência JSON-válida; bloqueio abaixo usa o reporte
        evidence = ExecutionEvidence(
            executor=self.name,
            command=tuple(redact(part) for part in argv),
            exit_code=exit_code, stdout_tail=_tail(stdout),
            stderr_tail=_tail(stderr), started_at=started_at,
            finished_at=_now(), duration_ms=duration_ms, timed_out=timed_out,
            cost_usd=cost,
            cost_source="reported" if cost is not None else "unknown",
            files_changed=files,
            files_changed_known=files_known)
        if timed_out:
            return ExecutionResult(ExecutionStatus.TIMEOUT, evidence,
                                   f"Timeout de {request.timeout_seconds}s atingido.")
        if cost_reported is not None and cost_reported > request.max_cost_usd:
            shown = (f"US$ {cost_reported:.4f}"
                     if math.isfinite(cost_reported) else "valor não finito")
            return ExecutionResult(
                ExecutionStatus.BLOCKED_COST, evidence,
                f"Custo reportado {shown} acima do limite "
                f"US$ {request.max_cost_usd:.2f}; resultado não aceito.")
        if exit_code != 0:
            return ExecutionResult(ExecutionStatus.FAILED, evidence,
                                   f"Exit code {exit_code}.")
        return ExecutionResult(ExecutionStatus.SUCCESS, evidence)


class AiderExecutor(SubprocessExecutor):
    """aider (open source). Flags to re-verify before first real use.

    Deliberately no auto-commit and no --yes-always: commits/PRs stay behind
    the approval flow, and a prompt that needs a human hits the timeout
    instead of being auto-approved.
    """

    name = "aider"
    binary = "aider"
    cost_mode = CostMode.METERED  # depends on the model/provider configured

    def build_command(self, request: ExecutionRequest) -> tuple[str, ...]:
        argv = ["aider", "--no-auto-commits", "--message", request.instruction]
        if request.model:
            argv += ["--model", request.model]
        argv += list(request.files)
        return tuple(argv)


class OpenCodeExecutor(SubprocessExecutor):
    """opencode (open source). Flags to re-verify before first real use."""

    name = "opencode"
    binary = "opencode"
    cost_mode = CostMode.METERED  # depends on the model/provider configured

    def build_command(self, request: ExecutionRequest) -> tuple[str, ...]:
        argv = ["opencode", "run", request.instruction]
        if request.model:
            argv += ["--model", request.model]
        return tuple(argv)


EXECUTORS: dict[str, Callable[..., ExecutorAdapter]] = {
    "mock": MockExecutor,
    "aider": AiderExecutor,
    "opencode": OpenCodeExecutor,
}


def make_executor(name: str, **kwargs) -> ExecutorAdapter:
    if name not in EXECUTORS:
        raise ValueError(f"Executor desconhecido: {name} (use {sorted(EXECUTORS)})")
    return EXECUTORS[name](**kwargs)


def run_gated(store, adapter: ExecutorAdapter,
              request: ExecutionRequest) -> ExecutionResult:
    """Approval gate in front of any adapter.

    Without an unconsumed approval for this exact action+payload, nothing
    executes: a (idempotent) approval is requested and WAITING_APPROVAL is
    returned.  With one, it is consumed *before* execution, so a crash or a
    second call can never reuse the same human decision.
    """
    request.validate()
    # Não pedir nem consumir aprovação humana p/ execução que já nasce
    # bloqueada por custo ou binário ausente: nada executaria e a decisão
    # de uso único seria queimada à toa.
    blocked = cost_gate(adapter, request)
    if blocked is not None:
        return blocked
    if not adapter.available():
        return _blocked(adapter.name, ExecutionStatus.UNAVAILABLE,
                        f"Executor '{adapter.name}' indisponível; "
                        "aprovação não foi pedida nem consumida.")
    if request.requires_approval:
        # Aprovacao vale p/ ESTE executor/modo de custo: aprovar o mock
        # nao autoriza o aider com a mesma instrucao.
        payload = {**request.approval_payload(), "executor": adapter.name,
                   "cost_mode": adapter.cost_mode.value}
        approval = store.find_approved(request.task_id,
                                       request.approval_action, payload)
        if approval is None:
            approval_id = store.request_approval(
                request.task_id, request.approval_action, payload=payload)
            return _blocked(
                adapter.name, ExecutionStatus.WAITING_APPROVAL,
                f"Aguardando aprovação humana #{approval_id} para "
                f"'{request.approval_action}'; nada foi executado.")
        store.consume_approval(approval.id)
    return adapter.execute(request)
