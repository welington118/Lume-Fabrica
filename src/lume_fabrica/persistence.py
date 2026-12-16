"""Persistência local SQLite para tarefas e trilha de auditoria."""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from collections.abc import Iterator

from .models import Task, TaskStatus


class SQLiteTaskStore:
    """Armazena tarefas e eventos em um banco SQLite local."""

    def __init__(self, database: str | Path = "data/lume_fabrica.db") -> None:
        self.database = str(database)
        if self.database != ":memory:":
            Path(self.database).parent.mkdir(parents=True, exist_ok=True)
        with self._connection() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS tasks (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    description TEXT NOT NULL,
                    project TEXT NOT NULL,
                    branch TEXT NOT NULL,
                    status TEXT NOT NULL,
                    attempts INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    task_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    details TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                );
                CREATE INDEX IF NOT EXISTS idx_events_task_id ON events(task_id);
                """
            )

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.database, timeout=10)
        connection.row_factory = sqlite3.Row
        return connection

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        connection = self._connect()
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def save_task(self, task: Task) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO tasks
                (id, title, description, project, branch, status, attempts, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    title=excluded.title, description=excluded.description,
                    project=excluded.project, branch=excluded.branch,
                    status=excluded.status, attempts=excluded.attempts,
                    updated_at=excluded.updated_at
                """,
                (task.id, task.title, task.description, task.project, task.branch,
                 task.status.value, task.attempts, task.created_at, task.updated_at),
            )

    @staticmethod
    def _to_task(row: sqlite3.Row) -> Task:
        return Task(
            id=row["id"], title=row["title"], description=row["description"],
            project=row["project"], branch=row["branch"],
            status=TaskStatus(row["status"]), attempts=row["attempts"],
            created_at=row["created_at"], updated_at=row["updated_at"],
        )

    def get_task(self, task_id: str) -> Task | None:
        with self._connect() as connection:
            row = connection.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
        return self._to_task(row) if row else None

    def list_tasks(self) -> list[Task]:
        with self._connect() as connection:
            rows = connection.execute("SELECT * FROM tasks ORDER BY created_at, id").fetchall()
        return [self._to_task(row) for row in rows]

    def record_event(self, task_id: str, event_type: str, details: dict[str, Any] | None = None) -> None:
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO events (task_id, event_type, details) VALUES (?, ?, ?)",
                (task_id, event_type, json.dumps(details or {}, ensure_ascii=False, sort_keys=True)),
            )

    def list_events(self, task_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT id, task_id, event_type, details, created_at FROM events "
                "WHERE task_id = ? ORDER BY id", (task_id,)
            ).fetchall()
        return [{**dict(row), "details": json.loads(row["details"])} for row in rows]
