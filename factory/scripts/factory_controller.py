#!/usr/bin/env python3
"""Safe, local-first control plane for Lume App Factory.

This controller records project/task state and evidence. It deliberately does
not execute project commands, agent prompts, Gradle, shell scripts or workflows.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
PROJECT_ID = re.compile(r"^[a-z][a-z0-9-]{1,47}$")
TASK_ID = re.compile(r"^[a-z][a-z0-9-]{1,63}$")
STATES = {
    "NOT_STARTED", "READY", "RUNNING", "PASSED", "FAILED",
    "BLOCKED_NO_RUNNER", "BLOCKED_MISSING_HOST",
    "BLOCKED_MISSING_CREDENTIAL", "NEEDS_HUMAN_APPROVAL",
    "NOT_APPLICABLE",
}
TRANSITIONS = {
    "NOT_STARTED": {"READY", "NOT_APPLICABLE"},
    "READY": {"RUNNING", "BLOCKED_NO_RUNNER", "BLOCKED_MISSING_HOST",
              "BLOCKED_MISSING_CREDENTIAL", "NEEDS_HUMAN_APPROVAL", "NOT_APPLICABLE"},
    "RUNNING": {"PASSED", "FAILED", "BLOCKED_NO_RUNNER", "BLOCKED_MISSING_HOST",
                "BLOCKED_MISSING_CREDENTIAL", "NEEDS_HUMAN_APPROVAL"},
    "FAILED": {"READY", "NEEDS_HUMAN_APPROVAL"},
    "BLOCKED_NO_RUNNER": {"READY", "NEEDS_HUMAN_APPROVAL"},
    "BLOCKED_MISSING_HOST": {"READY", "NEEDS_HUMAN_APPROVAL"},
    "BLOCKED_MISSING_CREDENTIAL": {"READY", "NEEDS_HUMAN_APPROVAL"},
    "NEEDS_HUMAN_APPROVAL": {"READY", "NOT_APPLICABLE"},
    "PASSED": set(),
    "NOT_APPLICABLE": set(),
}
SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


class FactoryError(Exception):
    pass


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise FactoryError(f"Arquivo não encontrado: {path}") from exc
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FactoryError(f"JSON inválido em {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise FactoryError(f"Esperado objeto JSON em {path}")
    return value


def write_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temp.replace(path)


def validate_manifest(data: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if data.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"schema_version deve ser {SCHEMA_VERSION}")
    project_id = data.get("project_id")
    if not isinstance(project_id, str) or not PROJECT_ID.fullmatch(project_id):
        errors.append("project_id deve conter 2-48 caracteres minúsculos, números ou hífen")
    package_id = data.get("application_id")
    if not isinstance(package_id, str) or not re.fullmatch(
        r"[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){1,5}", package_id
    ):
        errors.append("application_id Android inválido")
    if data.get("platform") != "android":
        errors.append("platform deve ser android")
    if type(data.get("min_sdk")) is not int or type(data.get("target_sdk")) is not int:
        errors.append("min_sdk e target_sdk devem ser inteiros")
    elif data["min_sdk"] < 21 or data["target_sdk"] < data["min_sdk"]:
        errors.append("faixa SDK inválida")
    if not isinstance(data.get("source_branch"), str) or not data["source_branch"].startswith("recovery/"):
        errors.append("source_branch deve apontar para uma base recovery/")
    if data.get("release_automation") is not False:
        errors.append("release_automation deve ser false nesta fase")
    tasks = data.get("initial_tasks", [])
    if not isinstance(tasks, list):
        errors.append("initial_tasks deve ser uma lista")
    elif any(not isinstance(task, str) or not TASK_ID.fullmatch(task) for task in tasks):
        errors.append("initial_tasks contém identificador inválido")
    elif len(tasks) != len(set(tasks)):
        errors.append("initial_tasks não pode conter tarefas duplicadas")
    return errors


def project_file(root: Path, project_id: str) -> Path:
    if not PROJECT_ID.fullmatch(project_id):
        raise FactoryError("project_id inválido")
    return root / "projects" / f"{project_id}.json"


def load_project(root: Path, project_id: str) -> tuple[Path, dict[str, Any]]:
    path = project_file(root, project_id)
    data = read_json(path)
    manifest = data.get("project")
    if not isinstance(manifest, dict):
        raise FactoryError("Registro do projeto sem manifesto válido")
    errors = validate_manifest(manifest)
    if errors:
        raise FactoryError("; ".join(errors))
    if not isinstance(data.get("tasks"), list) or not isinstance(data.get("evidence"), list):
        raise FactoryError("Registro do projeto sem tarefas/evidências válidas")
    return path, data


def init_project(root: Path, manifest_path: Path) -> Path:
    manifest = read_json(manifest_path)
    errors = validate_manifest(manifest)
    if errors:
        raise FactoryError("; ".join(errors))
    dest = project_file(root, manifest["project_id"])
    if dest.exists():
        raise FactoryError(f"Projeto já existe: {manifest['project_id']}")
    tasks = []
    for task_id in manifest.get("initial_tasks", []):
        if not isinstance(task_id, str) or not TASK_ID.fullmatch(task_id):
            raise FactoryError(f"task id inválido: {task_id!r}")
        tasks.append({"task_id": task_id, "state": "NOT_STARTED", "history": []})
    record = {
        "schema_version": SCHEMA_VERSION,
        "project": manifest,
        "created_at": now(),
        "updated_at": now(),
        "tasks": tasks,
        "evidence": [],
    }
    write_json(dest, record)
    return dest


def transition(root: Path, project_id: str, task_id: str, new_state: str, note: str) -> None:
    if not TASK_ID.fullmatch(task_id):
        raise FactoryError("task_id inválido")
    if new_state not in STATES:
        raise FactoryError(f"Estado desconhecido: {new_state}")
    if len(note) > 1000:
        raise FactoryError("nota excede 1000 caracteres")
    path, record = load_project(root, project_id)
    task = next((item for item in record["tasks"] if item["task_id"] == task_id), None)
    if task is None:
        raise FactoryError(f"Tarefa não encontrada: {task_id}")
    old = task["state"]
    if new_state not in TRANSITIONS[old]:
        raise FactoryError(f"Transição não permitida: {old} -> {new_state}")
    if new_state == "PASSED" and not any(
        ev.get("task_id") == task_id and ev.get("kind") in {"test_report", "build_report"}
        for ev in record["evidence"]
    ):
        raise FactoryError("PASSED exige evidência test_report ou build_report")
    task["state"] = new_state
    task["history"].append({"from": old, "to": new_state, "at": now(), "note": note})
    record["updated_at"] = now()
    write_json(path, record)


def record_evidence(root: Path, project_id: str, task_id: str, kind: str,
                    evidence_path: Path) -> str:
    if not TASK_ID.fullmatch(task_id):
        raise FactoryError("task_id inválido")
    if kind not in {"log", "test_report", "build_report", "screenshot", "sbom", "review"}:
        raise FactoryError(f"Tipo de evidência não permitido: {kind}")
    if not evidence_path.is_file():
        raise FactoryError("Arquivo de evidência não encontrado")
    resolved = evidence_path.resolve()
    digest = hashlib.sha256(resolved.read_bytes()).hexdigest()
    path, record = load_project(root, project_id)
    if not any(t["task_id"] == task_id for t in record["tasks"]):
        raise FactoryError(f"Tarefa não encontrada: {task_id}")
    record["evidence"].append({
        "task_id": task_id, "kind": kind, "file_name": resolved.name,
        "sha256": digest, "size_bytes": resolved.stat().st_size, "recorded_at": now(),
    })
    record["updated_at"] = now()
    write_json(path, record)
    return digest


def status(root: Path, project_id: str) -> dict[str, Any]:
    _, record = load_project(root, project_id)
    counts = {state: 0 for state in sorted(STATES)}
    for task in record["tasks"]:
        counts[task["state"]] += 1
    return {"project_id": record["project"]["project_id"],
            "application_id": record["project"]["application_id"],
            "updated_at": record["updated_at"], "task_counts": counts,
            "tasks": [{"task_id": t["task_id"], "state": t["state"]} for t in record["tasks"]],
            "evidence_count": len(record["evidence"])}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Controlador seguro da Fábrica Lume")
    parser.add_argument("--root", type=Path, default=Path("factory/state"))
    sub = parser.add_subparsers(dest="command", required=True)
    init = sub.add_parser("init", help="Registrar projeto a partir de manifesto JSON")
    init.add_argument("manifest", type=Path)
    show = sub.add_parser("status", help="Mostrar estado do projeto")
    show.add_argument("project_id")
    move = sub.add_parser("transition", help="Alterar estado de uma tarefa")
    move.add_argument("project_id")
    move.add_argument("task_id")
    move.add_argument("new_state", choices=sorted(STATES))
    move.add_argument("--note", default="")
    ev = sub.add_parser("evidence", help="Registrar hash SHA-256 de evidência")
    ev.add_argument("project_id")
    ev.add_argument("task_id")
    ev.add_argument("kind", choices=["log", "test_report", "build_report", "screenshot", "sbom", "review"])
    ev.add_argument("file", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "init":
            print(init_project(args.root, args.manifest))
        elif args.command == "status":
            print(json.dumps(status(args.root, args.project_id), ensure_ascii=False, indent=2))
        elif args.command == "transition":
            transition(args.root, args.project_id, args.task_id, args.new_state, args.note)
            print("Estado atualizado.")
        elif args.command == "evidence":
            print(record_evidence(args.root, args.project_id, args.task_id, args.kind, args.file))
        return 0
    except FactoryError as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
