from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import StrEnum


class TaskStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"
    BLOCKED = "blocked"
    WAITING_APPROVAL = "waiting_approval"


class ApprovalStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    RETRY_REQUESTED = "retry_requested"
    EXPIRED = "expired"
    CONSUMED = "consumed"  # approved and already used exactly once


@dataclass(frozen=True)
class Approval:
    id: int
    task_id: int
    action: str
    status: ApprovalStatus
    payload_hash: str = ""
    decided_by: str = ""
    reason: str = ""
    retry_count: int = 0
    created_at: str = ""
    decided_at: str | None = None
    expires_at: str | None = None


@dataclass(frozen=True)
class Agent:
    id: str
    name: str
    responsibility: str
    capabilities: tuple[str, ...]

    def __post_init__(self) -> None:
        # Registro inválido falhava em silêncio: id duplicado sobrescrevia
        # AGENTS_BY_ID, capabilities como list quebrava o hash do frozen
        # dataclass e string solta virava "capabilities" por caractere.
        if not isinstance(self.id, str) or not re.fullmatch(
                r"[a-z][a-z0-9_-]{0,63}", self.id):
            raise ValueError(f"agent.id inválido: {self.id!r}")
        for name in ("name", "responsibility"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip() or len(value) > 300:
                raise ValueError(f"agent.{name} vazio ou maior que 300 caracteres")
            if any(ord(c) < 32 or ord(c) == 127 for c in value):
                # Nome/responsabilidade com \n/NUL gravavam e quebravam
                # status/dashboard/relatorio (sonda agentes 2026-12-31).
                raise ValueError(f"agent.{name} com caractere de controle")
        if not isinstance(self.capabilities, tuple) or not self.capabilities:
            raise ValueError("agent.capabilities deve ser tupla não vazia")
        if len(set(self.capabilities)) != len(self.capabilities) or any(
                not isinstance(c, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", c)
                for c in self.capabilities):
            raise ValueError(f"agent.capabilities inválidas: {self.capabilities!r}")


@dataclass(frozen=True)
class Project:
    id: str
    name: str
    repository: str
    authorized_branch: str
    local_path: str = ""
    test_command: str = ""
    build_command: str = ""


@dataclass
class Task:
    id: int
    project_id: str
    agent_id: str
    title: str
    kind: str
    status: TaskStatus
    attempts: int = 0
    max_attempts: int = 3
    payload: dict = field(default_factory=dict)
    result: dict = field(default_factory=dict)
    error: str = ""
    next_attempt_at: str | None = None  # backoff de retry; None = pronta agora
    # Geracao monotona do claim (sonda contencao-multiprocesso
    # 2026-12-31): incrementa a cada claim e nunca volta, ao contrario
    # de attempts (release decrementa, retry de aprovacao zera).
    # Token de fencing completo = (attempts, claim_generation).
    claim_generation: int = 0
