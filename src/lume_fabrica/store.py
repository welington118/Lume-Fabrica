from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

from .agents import AGENTS
from .models import Project, Task, TaskStatus


def _now() -> str:
    return datetime.now(UTC).isoformat()


SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, repository TEXT NOT NULL,
  authorized_branch TEXT NOT NULL, local_path TEXT NOT NULL DEFAULT '',
  test_command TEXT NOT NULL DEFAULT '', build_command TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS agents (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, responsibility TEXT NOT NULL,
  capabilities TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS tasks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id TEXT NOT NULL REFERENCES projects(id),
  agent_id TEXT NOT NULL REFERENCES agents(id),
  title TEXT NOT NULL, kind TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 3,
  payload TEXT NOT NULL DEFAULT '{}',
  result TEXT NOT NULL DEFAULT '{}',
  error TEXT NOT NULL DEFAULT '',
  idempotency_key TEXT UNIQUE,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL, started_at TEXT
);
CREATE TABLE IF NOT EXISTS task_dependencies (
  task_id INTEGER NOT NULL REFERENCES tasks(id),
  depends_on INTEGER NOT NULL REFERENCES tasks(id),
  PRIMARY KEY (task_id, depends_on)
);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, task_id INTEGER,
  level TEXT NOT NULL, message TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS approvals (
  id INTEGER PRIMARY KEY AUTOINCREMENT, task_id INTEGER NOT NULL,
  action TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
  created_at TEXT NOT NULL, decided_at TEXT
);
CREATE TABLE IF NOT EXISTS reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT, project_id TEXT NOT NULL,
  title TEXT NOT NULL, body TEXT NOT NULL, created_at TEXT NOT NULL
);
"""


class Store:
    """SQLite technical memory: queue, dependencies, recovery and audit log."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.path)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executescript(SCHEMA)
        self.seed_agents()

    def close(self) -> None:
        self.db.close()

    def seed_agents(self) -> None:
        with self.db:
            self.db.executemany(
                "INSERT OR REPLACE INTO agents VALUES (?,?,?,?)",
                [(a.id, a.name, a.responsibility, json.dumps(a.capabilities)) for a in AGENTS],
            )

    def add_project(self, project: Project) -> None:
        with self.db:
            self.db.execute(
                "INSERT OR REPLACE INTO projects VALUES (?,?,?,?,?,?,?)",
                (project.id, project.name, project.repository, project.authorized_branch,
                 project.local_path, project.test_command, project.build_command),
            )

    def get_project(self, project_id: str) -> Project:
        row = self.db.execute("SELECT * FROM projects WHERE id=?", (project_id,)).fetchone()
        if row is None:
            raise KeyError(f"Projeto não cadastrado: {project_id}")
        return Project(**dict(row))

    def list_projects(self) -> list[Project]:
        return [Project(**dict(r)) for r in self.db.execute("SELECT * FROM projects ORDER BY name")]

    def create_task(self, *, project_id: str, agent_id: str, title: str, kind: str,
                    depends_on: list[int] | None = None, payload: dict | None = None,
                    max_attempts: int = 3, idempotency_key: str | None = None) -> int:
        if idempotency_key:
            existing = self.db.execute(
                "SELECT id FROM tasks WHERE idempotency_key=?", (idempotency_key,)
            ).fetchone()
            if existing:
                return int(existing["id"])
        now = _now()
        with self.db:
            cursor = self.db.execute(
                """INSERT INTO tasks
                   (project_id,agent_id,title,kind,max_attempts,payload,idempotency_key,created_at,updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                (project_id, agent_id, title, kind, max_attempts,
                 json.dumps(payload or {}), idempotency_key, now, now),
            )
            task_id = int(cursor.lastrowid)
            self.db.executemany(
                "INSERT INTO task_dependencies VALUES (?,?)",
                [(task_id, dep) for dep in (depends_on or [])],
            )
            self._event(task_id, "info", f"Tarefa criada: {title}")
        return task_id

    def _event(self, task_id: int | None, level: str, message: str) -> None:
        self.db.execute(
            "INSERT INTO events(task_id,level,message,created_at) VALUES (?,?,?,?)",
            (task_id, level, message, _now()),
        )

    def log(self, task_id: int | None, message: str, level: str = "info") -> None:
        with self.db:
            self._event(task_id, level, message)

    def recover_interrupted(self, *, stale_after_minutes: int = 60) -> int:
        """Return stale running tasks to the queue without repeating done work."""
        cutoff = (datetime.now(UTC) - timedelta(minutes=stale_after_minutes)).isoformat()
        with self.db:
            cursor = self.db.execute(
                """UPDATE tasks SET status='pending', started_at=NULL, updated_at=?
                   WHERE status='running' AND (started_at IS NULL OR started_at < ?)""",
                (_now(), cutoff),
            )
            count = cursor.rowcount
            if count:
                self._event(None, "warning", f"{count} tarefa(s) interrompida(s) recuperada(s).")
        return count

    def claim_next_task(self) -> Task | None:
        row = self.db.execute(
            """SELECT t.* FROM tasks t
               WHERE t.status='pending' AND t.attempts < t.max_attempts
                 AND NOT EXISTS (
                   SELECT 1 FROM task_dependencies d
                   JOIN tasks dep ON dep.id=d.depends_on
                   WHERE d.task_id=t.id AND dep.status != 'done')
               ORDER BY t.id LIMIT 1"""
        ).fetchone()
        if row is None:
            return None
        now = _now()
        with self.db:
            self.db.execute(
                "UPDATE tasks SET status='running', attempts=attempts+1, started_at=?, updated_at=? WHERE id=?",
                (now, now, row["id"]),
            )
            self._event(row["id"], "info", "Tarefa iniciada.")
        return self.get_task(int(row["id"]))

    def get_task(self, task_id: int) -> Task:
        row = self.db.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
        if row is None:
            raise KeyError(task_id)
        return Task(
            id=row["id"], project_id=row["project_id"], agent_id=row["agent_id"],
            title=row["title"], kind=row["kind"], status=TaskStatus(row["status"]),
            attempts=row["attempts"], max_attempts=row["max_attempts"],
            payload=json.loads(row["payload"]), result=json.loads(row["result"]),
            error=row["error"],
        )

    def complete_task(self, task_id: int, result: dict) -> None:
        with self.db:
            self.db.execute(
                "UPDATE tasks SET status='done', result=?, error='', updated_at=? WHERE id=?",
                (json.dumps(result, ensure_ascii=False), _now(), task_id),
            )
            self._event(task_id, "info", "Tarefa concluída com evidências registradas.")

    def fail_task(self, task_id: int, error: str) -> TaskStatus:
        task = self.get_task(task_id)
        status = TaskStatus.PENDING if task.attempts < task.max_attempts else TaskStatus.FAILED
        with self.db:
            self.db.execute(
                "UPDATE tasks SET status=?, error=?, started_at=NULL, updated_at=? WHERE id=?",
                (status.value, error, _now(), task_id),
            )
            self._event(task_id, "error", error)
        return status

    def request_approval(self, task_id: int, action: str) -> int:
        with self.db:
            cursor = self.db.execute(
                "INSERT INTO approvals(task_id,action,created_at) VALUES (?,?,?)",
                (task_id, action, _now()),
            )
            self.db.execute(
                "UPDATE tasks SET status='waiting_approval', updated_at=? WHERE id=?",
                (_now(), task_id),
            )
            return int(cursor.lastrowid)

    def add_report(self, project_id: str, title: str, body: str) -> int:
        with self.db:
            cursor = self.db.execute(
                "INSERT INTO reports(project_id,title,body,created_at) VALUES (?,?,?,?)",
                (project_id, title, body, _now()),
            )
            return int(cursor.lastrowid)

    def status(self) -> dict:
        def counts(table: str, column: str = "status") -> dict:
            return {r[0]: r[1] for r in self.db.execute(
                f"SELECT {column}, COUNT(*) FROM {table} GROUP BY {column}")}

        return {
            "projects": [p.__dict__ for p in self.list_projects()],
            "agents": [dict(r) for r in self.db.execute("SELECT id,name,responsibility FROM agents ORDER BY name")],
            "tasks_by_status": counts("tasks"),
            "approvals_by_status": counts("approvals"),
            "recent_events": [dict(r) for r in self.db.execute(
                "SELECT level,message,created_at FROM events ORDER BY id DESC LIMIT 20")],
            "reports": [dict(r) for r in self.db.execute(
                "SELECT id,project_id,title,created_at FROM reports ORDER BY id DESC LIMIT 20")],
        }
