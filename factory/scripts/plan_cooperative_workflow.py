#!/usr/bin/env python3
"""Validate and plan a cooperative cross-platform task DAG; never executes work."""
from __future__ import annotations
import argparse, json, sys
from pathlib import Path
from factory.scripts.plan_cross_platform_work import plan as plan_task

def validate_graph(workflow: dict) -> list[dict]:
    tasks = workflow.get("tasks")
    if not isinstance(tasks, list) or not tasks:
        raise ValueError("tasks must be a non-empty array")
    by_id = {}
    for task in tasks:
        if not isinstance(task, dict):
            raise ValueError("each task must be an object")
        task_id = task.get("task_id")
        if not isinstance(task_id, str) or not task_id:
            raise ValueError("every task needs a non-empty task_id")
        if task_id in by_id:
            raise ValueError("duplicate task_id: " + task_id)
        deps = task.get("depends_on", [])
        if not isinstance(deps, list) or not all(isinstance(x, str) and x for x in deps):
            raise ValueError("depends_on must be an array of non-empty task IDs")
        by_id[task_id] = task
    for task_id, task in by_id.items():
        for dep in task.get("depends_on", []):
            if dep not in by_id:
                raise ValueError(f"{task_id} depends on unknown task {dep}")
            if dep == task_id:
                raise ValueError(f"{task_id} cannot depend on itself")
    remaining = {key: set(value.get("depends_on", [])) for key, value in by_id.items()}
    ordered = []
    while remaining:
        ready = [key for key in by_id if key in remaining and not remaining[key]]
        if not ready:
            raise ValueError("task graph contains a dependency cycle")
        for key in ready:
            ordered.append(by_id[key])
            remaining.pop(key)
        for deps in remaining.values():
            deps.difference_update(ready)
    return ordered

def _parallel_groups(tasks: list[dict]) -> list[dict]:
    groups = {}
    for task in tasks:
        groups.setdefault(task["parallel_group"], []).append(task["task_id"])
    return [{"group_id": key, "task_ids": value} for key, value in groups.items()]

def plan_workflow(workflow: dict, registry: dict) -> dict:
    ordered = validate_graph(workflow)
    planned = []
    for task in ordered:
        planned.append({
            "task_id": task["task_id"],
            "depends_on": task.get("depends_on", []),
            "target_platform": task.get("target_platform"),
            "phase": task.get("phase", ""),
            "parallel_group": task.get("parallel_group", "default"),
            "placement": plan_task(task, registry),
        })
    return {
        "schema_version": 1,
        "workflow_id": workflow.get("workflow_id", "unspecified"),
        "project_id": workflow.get("project_id", "unspecified"),
        "execution_started": False,
        "execution_mode": "PLAN_ONLY",
        "task_order": [item["task_id"] for item in planned],
        "parallel_groups": _parallel_groups(planned),
        "tasks": planned,
        "safety": {"no_worker_contacted": True, "no_code_executed": True,
                   "no_auto_merge_or_release": True,
                   "blocked_and_conditional_are_never_passed": True},
        "warning": "Planning only; no worker was contacted and no task was executed.",
    }

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--workflow", type=Path, required=True)
    parser.add_argument("--registry", type=Path, default=Path("factory/orchestration/worker-capability-matrix.json"))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        workflow = json.loads(args.workflow.read_text(encoding="utf-8"))
        registry = json.loads(args.registry.read_text(encoding="utf-8"))
        result = plan_workflow(workflow, registry)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print("ERROR: " + str(exc), file=sys.stderr)
        return 2
    rendered = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
