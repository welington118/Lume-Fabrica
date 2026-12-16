"""Orquestrador inicial: fila em memória, limite de tentativas e execução explícita."""
from collections.abc import Callable, Iterable
from .models import Task, TaskStatus


class Orchestrator:
    def __init__(self, *, max_attempts: int = 3) -> None:
        if max_attempts < 1:
            raise ValueError("max_attempts deve ser pelo menos 1")
        self.max_attempts = max_attempts
        self.tasks: dict[str, Task] = {}

    def add(self, task: Task) -> Task:
        self.tasks[task.id] = task
        return task

    def run_one(self, task_id: str, worker: Callable[[Task], bool]) -> Task:
        task = self.tasks[task_id]
        if task.status in {TaskStatus.SUCCEEDED, TaskStatus.BLOCKED}:
            return task
        if task.attempts >= self.max_attempts:
            task.status = TaskStatus.BLOCKED
            task.touch()
            return task

        task.status = TaskStatus.RUNNING
        task.attempts += 1
        task.touch()
        try:
            task.status = TaskStatus.SUCCEEDED if worker(task) else TaskStatus.FAILED
        except Exception:
            task.status = TaskStatus.FAILED
        task.touch()
        return task

    def pending(self) -> Iterable[Task]:
        return (task for task in self.tasks.values() if task.status == TaskStatus.PENDING)
