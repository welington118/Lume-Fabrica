from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


class TaskStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"
    BLOCKED = "blocked"
    WAITING_APPROVAL = "waiting_approval"


@dataclass(frozen=True)
class Agent:
    id: str
    name: str
    responsibility: str
    capabilities: tuple[str, ...]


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
