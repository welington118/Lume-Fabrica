#!/usr/bin/env python3
"""Filesystem task queue for Lume Factory.

This module schedules typed work only. It never executes shell commands, scripts,
Gradle, agents, or manifest-provided instructions.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import uuid
from pathlib import Path
from typing import Any

TASK_TYPES = {
    "SPECIFY", "GENERATE_ANDROID", "STATIC_CHECKS", "UNIT_TESTS",
    "BUILD_DEBUG", "EMULATOR_TESTS", "SECURITY_REVIEW", "DRAFT_PR",
}
TASK_STATES = {"QUEUED", "RUNNING", "SUCCEEDED", "FAILED", "CANCELLED"}
PROJECT_ID = re.compile(r"^[a-z][a-z0-9-]{1,47}$")
WORKER_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
ALLOWED_PAYLOAD_KEYS = {"project_id", "description", "manifest_id", "source_commit", "spec_ref"}
MAX_PAYLOAD_BYTES = 16_384


class QueueError(Exception):
    pass


def _atomic_json(path: Path, value: dict[str, Any]) -> None:
    temp = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    try:
        with temp.open("x", encoding="utf-8") as handle:
            json.dump(value, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    finally:
        try:
            temp.unlink()
        except FileNotFoundError:
            pass


class TaskQueue:
    """Single-host queue using atomic mkdir as a small cross-process mutex."""

    def __init__(self, root: Path, lock_timeout: float = 5.0):
        self.root = root.resolve()
        self.tasks_dir = self.root / "tasks"
        self.lock_dir = self.root / ".queue-lock"
        self.lock_timeout = lock_timeout
        self.tasks_dir.mkdir(parents=True, exist_ok=True)

    def _locked(self):
        class Lock:
            def __init__(inner, outer):
                inner.outer = outer
            def __enter__(inner):
                deadline = time.monotonic() + inner.outer.lock_timeout
                while True:
                    try:
                        inner.outer.lock_dir.mkdir()
                        return inner
                    except FileExistsError:
                        if time.monotonic() >= deadline:
                            raise QueueError("Fila bloqueada; verifique lock abandonado antes de removê-lo")
                        time.sleep(0.05)
            def __exit__(inner, exc_type, exc, tb):
                inner.outer.lock_dir.rmdir()
        return Lock(self)

    def _path(self, task_id: str) -> Path:
        try:
            parsed = uuid.UUID(task_id)
        except (ValueError, TypeError, AttributeError) as exc:
            raise QueueError("task_id inválido") from exc
        if str(parsed) != task_id:
            raise QueueError("task_id deve ser UUID canônico")
        return self.tasks_dir / (task_id + ".json")

    def enqueue(self, task_type: str, payload: dict[str, Any]) -> str:
        if task_type not in TASK_TYPES:
            raise QueueError("tipo de tarefa não permitido")
        if not isinstance(payload, dict) or set(payload) - ALLOWED_PAYLOAD_KEYS:
            raise QueueError("payload contém campos não permitidos")
        if not isinstance(payload.get("project_id"), str) or not PROJECT_ID.fullmatch(payload["project_id"]):
            raise QueueError("payload exige project_id válido")
        for key, value in payload.items():
            if not isinstance(value, str) or not value.strip() or len(value) > 2048:
                raise QueueError(f"payload.{key} deve ser texto não vazio de até 2048 caracteres")
        if len(json.dumps(payload, ensure_ascii=False).encode("utf-8")) > MAX_PAYLOAD_BYTES:
            raise QueueError("payload excede o limite")
        task_id = str(uuid.uuid4())
        record = {
            "schema_version": 1, "task_id": task_id, "task_type": task_type,
            "state": "QUEUED", "payload": payload, "created_at": time.time(),
            "attempts": 0, "lease": None, "result": None,
        }
        with self._locked():
            _atomic_json(self._path(task_id), record)
        return task_id

    def list_tasks(self) -> list[dict[str, Any]]:
        with self._locked():
            records = []
            for path in sorted(self.tasks_dir.glob("*.json")):
                try:
                    item = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError) as exc:
                    raise QueueError(f"registro de tarefa corrompido: {path.name}") from exc
                records.append(item)
            return records

    def claim(self, worker_id: str, lease_seconds: int = 900) -> dict[str, Any] | None:
        if not isinstance(worker_id, str) or not WORKER_ID.fullmatch(worker_id):
            raise QueueError("worker_id inválido")
        if type(lease_seconds) is not int or not 30 <= lease_seconds <= 3600:
            raise QueueError("lease_seconds deve ficar entre 30 e 3600")
        with self._locked():
            now = time.time()
            items = []
            for path in sorted(self.tasks_dir.glob("*.json")):
                item = json.loads(path.read_text(encoding="utf-8"))
                lease = item.get("lease") or {}
                if item.get("state") == "RUNNING" and lease.get("expires_at", now + 1) <= now:
                    item["state"] = "QUEUED"
                    item["lease"] = None
                    _atomic_json(path, item)
                if item.get("state") == "QUEUED":
                    items.append((path, item))
            if not items:
                return None
            path, item = items[0]
            claim_id = str(uuid.uuid4())
            item["state"] = "RUNNING"
            item["attempts"] += 1
            item["lease"] = {
                "worker_id": worker_id, "claim_id": claim_id,
                "expires_at": now + lease_seconds,
            }
            _atomic_json(path, item)
            return item

    def finish(self, task_id: str, worker_id: str, claim_id: str,
               outcome: str, report_sha256: str | None = None) -> None:
        if outcome not in {"SUCCEEDED", "FAILED"}:
            raise QueueError("resultado deve ser SUCCEEDED ou FAILED")
        if not WORKER_ID.fullmatch(worker_id):
            raise QueueError("worker_id inválido")
        if not isinstance(claim_id, str):
            raise QueueError("claim_id inválido")
        if outcome == "SUCCEEDED" and (
            not isinstance(report_sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", report_sha256)
        ):
            raise QueueError("SUCCEEDED exige SHA-256 de relatório")
        path = self._path(task_id)
        with self._locked():
            if not path.is_file():
                raise QueueError("tarefa não encontrada")
            item = json.loads(path.read_text(encoding="utf-8"))
            lease = item.get("lease") or {}
            if item.get("state") != "RUNNING" or lease.get("worker_id") != worker_id or lease.get("claim_id") != claim_id:
                raise QueueError("lease não pertence a este worker/claim")
            item["state"] = outcome
            item["result"] = {"report_sha256": report_sha256, "finished_at": time.time()}
            item["lease"] = None
            _atomic_json(path, item)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Fila segura da Fábrica Lume (não executa tarefas)")
    parser.add_argument("--root", type=Path, default=Path("factory/queue-state"))
    sub = parser.add_subparsers(dest="command", required=True)
    add = sub.add_parser("enqueue")
    add.add_argument("task_type", choices=sorted(TASK_TYPES))
    add.add_argument("--project-id", required=True)
    add.add_argument("--description", required=True)
    claim = sub.add_parser("claim")
    claim.add_argument("--worker-id", required=True)
    claim.add_argument("--lease-seconds", type=int, default=900)
    sub.add_parser("list")
    args = parser.parse_args(argv)
    queue = TaskQueue(args.root)
    try:
        if args.command == "enqueue":
            print(queue.enqueue(args.task_type, {"project_id": args.project_id, "description": args.description}))
        elif args.command == "claim":
            print(json.dumps(queue.claim(args.worker_id, args.lease_seconds), ensure_ascii=False, indent=2))
        else:
            print(json.dumps(queue.list_tasks(), ensure_ascii=False, indent=2))
        return 0
    except QueueError as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
