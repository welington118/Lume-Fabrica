#!/usr/bin/env python3
"""Create deterministic dependency-safe parallel batches; never dispatches or executes tasks."""
from __future__ import annotations
import argparse, json, re, sys
from pathlib import Path

TOP_LEVEL = {"schema_version", "workflow_id", "max_parallel", "per_platform_limit", "tasks"}
TASK_FIELDS = {"task_id", "depends_on", "target_platform", "priority", "exclusive_key"}
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")

def _positive_int(value, label, maximum=64):
    if isinstance(value, bool) or not isinstance(value, int) or value < 1 or value > maximum:
        raise ValueError(f"{label} must be an integer between 1 and {maximum}")
    return value

def validate_input(workflow: dict):
    if not isinstance(workflow, dict) or set(workflow) - TOP_LEVEL:
        raise ValueError("workflow contains unsupported top-level fields")
    if workflow.get("schema_version", 1) != 1:
        raise ValueError("unsupported schema_version")
    tasks = workflow.get("tasks")
    if not isinstance(tasks, list) or not tasks:
        raise ValueError("tasks must be a non-empty array")
    max_parallel = _positive_int(workflow.get("max_parallel", 4), "max_parallel")
    limits = workflow.get("per_platform_limit", {})
    if not isinstance(limits, dict):
        raise ValueError("per_platform_limit must be an object")
    platform_limits = {}
    for platform, limit in limits.items():
        if not isinstance(platform, str) or not ID_RE.fullmatch(platform):
            raise ValueError("per_platform_limit keys must be valid platform identifiers")
        platform_limits[platform] = _positive_int(limit, f"per_platform_limit[{platform}]", max_parallel)
    by_id = {}
    for task in tasks:
        if not isinstance(task, dict):
            raise ValueError("each task must be an object")
        if set(task) - TASK_FIELDS:
            raise ValueError("unsupported task fields: " + ", ".join(sorted(set(task) - TASK_FIELDS)))
        task_id = task.get("task_id")
        if not isinstance(task_id, str) or not ID_RE.fullmatch(task_id):
            raise ValueError("every task needs a valid task_id")
        if task_id in by_id:
            raise ValueError(f"duplicate task_id: {task_id}")
        deps = task.get("depends_on", [])
        if not isinstance(deps, list) or any(not isinstance(dep, str) or not ID_RE.fullmatch(dep) for dep in deps):
            raise ValueError(f"{task_id}: depends_on must contain valid task IDs")
        if len(deps) != len(set(deps)):
            raise ValueError(f"{task_id}: duplicate dependency")
        if task_id in deps:
            raise ValueError(f"{task_id} cannot depend on itself")
        platform = task.get("target_platform")
        if not isinstance(platform, str) or not ID_RE.fullmatch(platform):
            raise ValueError(f"{task_id}: target_platform is required")
        priority = task.get("priority", 50)
        if isinstance(priority, bool) or not isinstance(priority, int) or not 0 <= priority <= 100:
            raise ValueError(f"{task_id}: priority must be an integer from 0 to 100")
        exclusive = task.get("exclusive_key")
        if exclusive is not None and (not isinstance(exclusive, str) or not exclusive or len(exclusive) > 128):
            raise ValueError(f"{task_id}: exclusive_key must be a non-empty string of at most 128 characters")
        by_id[task_id] = {"task_id": task_id, "depends_on": list(deps), "target_platform": platform,
                          "priority": priority, "exclusive_key": exclusive}
    for task_id, task in by_id.items():
        for dep in task["depends_on"]:
            if dep not in by_id:
                raise ValueError(f"{task_id} depends on unknown task {dep}")
    return by_id, max_parallel, platform_limits

def plan_batches(workflow: dict) -> dict:
    by_id, max_parallel, platform_limits = validate_input(workflow)
    remaining, completed, batches = set(by_id), set(), []
    while remaining:
        ready = [by_id[task_id] for task_id in remaining
                 if set(by_id[task_id]["depends_on"]).issubset(completed)]
        if not ready:
            raise ValueError("task graph contains a dependency cycle")
        ready.sort(key=lambda task: (-task["priority"], task["task_id"]))
        selected, platform_counts, exclusive_keys = [], {}, set()
        for task in ready:
            if len(selected) >= max_parallel:
                break
            platform = task["target_platform"]
            if platform_counts.get(platform, 0) >= platform_limits.get(platform, max_parallel):
                continue
            exclusive = task["exclusive_key"]
            if exclusive is not None and exclusive in exclusive_keys:
                continue
            selected.append(task)
            platform_counts[platform] = platform_counts.get(platform, 0) + 1
            if exclusive is not None:
                exclusive_keys.add(exclusive)
        if not selected:
            raise ValueError("no ready task can be scheduled under the configured resource limits")
        task_ids = [task["task_id"] for task in selected]
        batches.append({"batch": len(batches) + 1, "task_ids": task_ids, "tasks": [
            {"task_id": t["task_id"], "depends_on": t["depends_on"], "target_platform": t["target_platform"],
             "priority": t["priority"], "exclusive_key": t["exclusive_key"]} for t in selected]})
        completed.update(task_ids)
        remaining.difference_update(task_ids)
    return {"schema_version": 1, "workflow_id": workflow.get("workflow_id", "unspecified"),
            "execution_mode": "PLAN_ONLY", "execution_started": False, "max_parallel": max_parallel,
            "per_platform_limit": platform_limits, "batches": batches,
            "task_order": [task_id for batch in batches for task_id in batch["task_ids"]],
            "safety": {"worker_contacted": False, "code_executed": False, "resources_reserved": False,
                       "auto_merge_or_release": False},
            "warning": "Batches are a scheduling proposal only; no task was dispatched, reserved, or executed."}

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        workflow = json.loads(args.input.read_text(encoding="utf-8"))
        result = plan_batches(workflow)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print("PARALLEL_PLAN_BLOCKED: " + str(exc), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
