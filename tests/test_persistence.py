from lume_fabrica.models import Task, TaskStatus
from lume_fabrica.orchestrator import Orchestrator
from lume_fabrica.persistence import SQLiteTaskStore


def test_task_survives_store_reopen(tmp_path):
    path = tmp_path / "factory.db"
    store = SQLiteTaskStore(path)
    task = Task(title="persist me", project="Lume")
    store.save_task(task)

    restored = SQLiteTaskStore(path).get_task(task.id)
    assert restored is not None
    assert restored.title == "persist me"
    assert restored.status == TaskStatus.PENDING


def test_orchestrator_restores_tasks_and_records_events(tmp_path):
    store = SQLiteTaskStore(tmp_path / "factory.db")
    engine = Orchestrator(store=store)
    task = engine.add(Task(title="audited task"))
    engine.run_one(task.id, lambda _: True)

    restarted = Orchestrator(store=SQLiteTaskStore(tmp_path / "factory.db"))
    assert restarted.tasks[task.id].status == TaskStatus.SUCCEEDED
    event_types = [event["event_type"] for event in store.list_events(task.id)]
    assert event_types == ["task_created", "task_started", "task_finished"]


def test_failed_worker_is_persisted(tmp_path):
    store = SQLiteTaskStore(tmp_path / "factory.db")
    engine = Orchestrator(store=store)
    task = engine.add(Task(title="failure"))

    engine.run_one(task.id, lambda _: False)
    restored = store.get_task(task.id)
    assert restored is not None
    assert restored.status == TaskStatus.FAILED
    assert store.list_events(task.id)[-1]["event_type"] == "task_finished"

def test_running_task_is_recovered_after_restart(tmp_path):
    store = SQLiteTaskStore(tmp_path / "factory.db")
    task = Task(title="interrupted")
    task.status = TaskStatus.RUNNING
    store.save_task(task)

    restarted = Orchestrator(store=SQLiteTaskStore(tmp_path / "factory.db"))
    assert restarted.tasks[task.id].status == TaskStatus.FAILED
    assert restarted.store.list_events(task.id)[0]["event_type"] == "task_recovered_after_interruption"
