from lume_fabrica.models import Task, TaskStatus
from lume_fabrica.orchestrator import Orchestrator


def test_successful_task_runs_once():
    engine = Orchestrator()
    task = engine.add(Task(title="smoke test"))
    result = engine.run_one(task.id, lambda _: True)
    assert result.status == TaskStatus.SUCCEEDED
    assert result.attempts == 1


def test_retries_are_bounded():
    engine = Orchestrator(max_attempts=2)
    task = engine.add(Task(title="failing task"))
    engine.run_one(task.id, lambda _: False)
    engine.run_one(task.id, lambda _: False)
    result = engine.run_one(task.id, lambda _: True)
    assert result.status == TaskStatus.BLOCKED
    assert result.attempts == 2


def test_worker_exception_is_recorded_as_failure():
    engine = Orchestrator()
    task = engine.add(Task(title="exception task"))

    def fail(_):
        raise RuntimeError("expected test failure")

    assert engine.run_one(task.id, fail).status == TaskStatus.FAILED
