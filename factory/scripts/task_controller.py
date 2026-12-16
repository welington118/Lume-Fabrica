"""Deterministic, zero-cost task planning controller for Lume Factory.

Plans and routes tasks only. It does not execute agents, invoke paid APIs,
access the network, create sandboxes, or write to GitHub.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PROFILE_FILE = ROOT / "knowledge" / "agent-profiles.json"
CATALOG_FILE = ROOT / "knowledge" / "skill-catalog.json"
REPOSITORY = "welington118/Lume2-Launcher"
TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,79}$")
DOCUMENT_KEYS = {"schema_version", "repository", "tasks"}
TASK_KEYS = {"task_id", "task_type", "goal", "repository", "priority", "dependencies"}
PRIORITIES = {1, 2, 3, 4, 5}


def _reject(reason: str, **extra: Any) -> dict[str, Any]:
    return {"status": "rejected", "execution_started": False, "reason": reason, **extra}


def _validate_document(document: Any) -> tuple[list[dict[str, Any]] | None, list[str]]:
    errors: list[str] = []
    if not isinstance(document, dict):
        return None, ["document must be a JSON object"]
    if set(document) != DOCUMENT_KEYS:
        return None, ["document must contain exactly: " + ", ".join(sorted(DOCUMENT_KEYS))]
    if type(document.get("schema_version")) is not int or document["schema_version"] != 1:
        errors.append("schema_version must be integer 1")
    if document.get("repository") != REPOSITORY:
        errors.append("repository is outside the authorized Lume repository")
    tasks = document.get("tasks")
    if not isinstance(tasks, list) or not tasks:
        errors.append("tasks must be a non-empty array")
        return None, errors

    seen: set[str] = set()
    normalized: list[dict[str, Any]] = []
    for index, task in enumerate(tasks):
        prefix = f"tasks[{index}]"
        if not isinstance(task, dict):
            errors.append(f"{prefix} must be an object")
            continue
        if set(task) != TASK_KEYS:
            errors.append(f"{prefix} must contain exactly: " + ", ".join(sorted(TASK_KEYS)))
            continue
        task_id = task.get("task_id")
        if not isinstance(task_id, str) or not TASK_ID_RE.fullmatch(task_id):
            errors.append(f"{prefix}.task_id is invalid")
        elif task_id in seen:
            errors.append(f"duplicate task_id: {task_id}")
        else:
            seen.add(task_id)
        for field in ("task_type", "goal", "repository"):
            if not isinstance(task.get(field), str) or not task[field].strip():
                errors.append(f"{prefix}.{field} must be a non-empty string")
        if task.get("repository") != REPOSITORY:
            errors.append(f"{prefix}.repository is outside the authorized Lume repository")
        priority = task.get("priority")
        if type(priority) is not int or priority not in PRIORITIES:
            errors.append(f"{prefix}.priority must be an integer from 1 (highest) to 5 (lowest)")
        dependencies = task.get("dependencies")
        if not isinstance(dependencies, list) or any(not isinstance(dep, str) or not TASK_ID_RE.fullmatch(dep) for dep in dependencies):
            errors.append(f"{prefix}.dependencies must be an array of valid task IDs")
        elif len(dependencies) != len(set(dependencies)):
            errors.append(f"{prefix}.dependencies must not contain duplicates")
        elif isinstance(task_id, str) and task_id in dependencies:
            errors.append(f"{prefix} cannot depend on itself")
        normalized.append(task)

    if errors:
        return None, errors

    ids = {task["task_id"] for task in normalized}
    for task in normalized:
        missing = sorted(set(task["dependencies"]) - ids)
        if missing:
            errors.append(f"{task['task_id']} has missing dependencies: {', '.join(missing)}")
    if errors:
        return None, errors
    return normalized, []


def _topological_order(tasks: list[dict[str, Any]]) -> tuple[list[str] | None, list[str]]:
    by_id = {task["task_id"]: task for task in tasks}
    indegree = {task_id: len(task["dependencies"]) for task_id, task in by_id.items()}
    dependents: dict[str, list[str]] = {task_id: [] for task_id in by_id}
    for task in tasks:
        for dependency in task["dependencies"]:
            dependents[dependency].append(task["task_id"])

    ready = [task_id for task_id, count in indegree.items() if count == 0]
    ordered: list[str] = []
    while ready:
        ready.sort(key=lambda task_id: (by_id[task_id]["priority"], task_id))
        current = ready.pop(0)
        ordered.append(current)
        for child in sorted(dependents[current]):
            indegree[child] -= 1
            if indegree[child] == 0:
                ready.append(child)
    if len(ordered) != len(tasks):
        cyclic = sorted(task_id for task_id, count in indegree.items() if count > 0)
        return None, cyclic
    return ordered, []


def build_plan(document: Any, profiles_doc: Any, catalog_doc: Any) -> dict[str, Any]:
    tasks, errors = _validate_document(document)
    if errors or tasks is None:
        return _reject("task document validation failed", errors=errors)

    ordered_ids, cyclic = _topological_order(tasks)
    if cyclic:
        return _reject("dependency cycle detected", cyclic_task_ids=cyclic)

    try:
        from factory.scripts.dispatch_task import dispatch_task
    except ModuleNotFoundError:
        from dispatch_task import dispatch_task

    by_id = {task["task_id"]: task for task in tasks}
    planned: list[dict[str, Any]] = []
    for position, task_id in enumerate(ordered_ids, start=1):
        task = by_id[task_id]
        dispatch_input = {
            "task_id": task["task_id"],
            "task_type": task["task_type"],
            "goal": task["goal"],
            "repository": task["repository"],
        }
        route = dispatch_task(dispatch_input, profiles_doc, catalog_doc)
        if route.get("status") == "rejected":
            return _reject(
                "one or more tasks could not be dispatched",
                task_id=task_id,
                dispatch=route,
            )
        planned.append({
            "order": position,
            "task_id": task_id,
            "priority": task["priority"],
            "dependencies": sorted(task["dependencies"]),
            "route": route,
            "execution_started": False,
        })

    return {
        "status": "plan_only_not_executable",
        "repository": REPOSITORY,
        "task_count": len(planned),
        "execution_started": False,
        "execution_allowed": False,
        "ordering": "topological; among currently ready tasks priority 1 is highest, then task_id",
        "tasks": planned,
        "limitations": [
            "Agent profiles are declarative and currently not_connected.",
            "No agent, model, external API, sandbox, process, or GitHub write operation was invoked.",
            "A separate verified zero-cost runtime and sandbox attestation are required before execution."
        ]
    }


def main() -> int:
    try:
        document = json.load(sys.stdin)
        profiles = json.loads(PROFILE_FILE.read_text(encoding="utf-8"))
        catalog = json.loads(CATALOG_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(json.dumps(_reject(f"input or registry load failed: {exc}"), ensure_ascii=False))
        return 2
    result = build_plan(document, profiles, catalog)
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return 0 if result.get("status") == "plan_only_not_executable" else 1


if __name__ == "__main__":
    raise SystemExit(main())
