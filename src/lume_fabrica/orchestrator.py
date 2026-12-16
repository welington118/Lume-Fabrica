"""Orquestrador com limite de tentativas e persistência opcional."""
from collections.abc import Callable, Iterable

from .models import Task, TaskStatus
from .persistence import SQLiteTaskStore


class Orchestrator:
    def __init__(
        self, *, max_attempts: int = 3, store: SQLiteTaskStore | None = None
    ) -> None:
        if max_attempts < 1:
            raise ValueError("max_attempts deve ser pelo menos 1")
        self.max_attempts = max_attempts
        self.store = store
        self.tasks: dict[str, Task] = {}
        if store is not None:
            self.tasks = {task.id: task for task in store.list_tasks()}
            for task in self.tasks.values():
                if task.status == TaskStatus.RUNNING:
                    task.status = TaskStatus.FAILED
                    task.touch()
                    self._save(task, "task_recovered_after_interruption")

    def _save(self, task: Task, event: str, details: dict | None = None) -> None:
        if self.store is not None:
            self.store.save_task(task)
            self.store.record_event(task.id, event, details)

    def add(self, task: Task) -> Task:
        self.tasks[task.id] = task
        self._save(task, "task_created")
        return task

    def run_one(self, task_id: str, worker: Callable[[Task], bool]) -> Task:
        task = self.tasks[task_id]
        if task.status in {TaskStatus.SUCCEEDED, TaskStatus.BLOCKED}:
            return task
        if task.attempts >= self.max_attempts:
            task.status = TaskStatus.BLOCKED
            task.touch()
            self._save(task, "task_blocked", {"reason": "max_attempts_reached"})
            return task

        task.status = TaskStatus.RUNNING
        task.attempts += 1
        task.touch()
        self._save(task, "task_started", {"attempt": task.attempts})
        try:
            succeeded = bool(worker(task))
            task.status = TaskStatus.SUCCEEDED if succeeded else TaskStatus.FAILED
        except Exception as error:
            task.status = TaskStatus.FAILED
            self._save(task, "worker_exception", {"error_type": type(error).__name__})
        task.touch()
        self._save(task, "task_finished", {"status": task.status.value})
        return task

    def pending(self) -> Iterable[Task]:
        return (task for task in self.tasks.values() if task.status == TaskStatus.PENDING)
