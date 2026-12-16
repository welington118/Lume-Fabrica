#!/usr/bin/env python3
"""Offline capability-based task placement planner; it never executes tasks."""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path


def plan(task: dict, registry: dict) -> dict:
    required = task.get("required_capabilities", [])
    target = task.get("target_platform")
    if not isinstance(required, list) or not all(isinstance(x, str) and x for x in required):
        raise ValueError("required_capabilities must be an array of non-empty strings")
    if not isinstance(target, str) or not target:
        raise ValueError("target_platform is required")
    candidates = []
    for worker in registry.get("workers", []):
        caps = set(worker.get("capabilities", []))
        conditional = set(worker.get("conditional_capabilities", []))
        missing = [cap for cap in required if cap not in caps and cap not in conditional]
        conditional_hits = [cap for cap in required if cap in conditional]
        runtime_ok = target in worker.get("target_runtime", [])
        phase = task.get("phase", "")
        if phase in {"target-build", "package-validation"}:
            native_builds = worker.get("native_build_targets", [])
            conditional_builds = worker.get("conditional_build_targets", [])
            declared_conditional = any(
                cap.startswith(target + "-") and "-if-" in cap for cap in required)
            if target in conditional_builds and declared_conditional:
                conditional_hits.append("cross-build-target:" + target)
            elif target not in native_builds:
                missing.append("compatible_build_host_for:" + target)
        if phase in {"runtime-test", "device-test", "ui-test"} and not runtime_ok:
            missing.append("matching_target_runtime:" + target)
        if missing:
            status = "BLOCKED"
        elif conditional_hits:
            status = "CONDITIONAL_REQUIRES_PREFLIGHT"
        else:
            status = "ELIGIBLE"
        candidates.append({
            "worker_id": worker.get("id"),
            "host_platform": worker.get("host_platform"),
            "status": status,
            "missing_capabilities": sorted(missing),
            "conditional_capabilities": sorted(conditional_hits),
            "target_runtime_match": runtime_ok,
            "notes": worker.get("notes", ""),
        })
    order = {"ELIGIBLE": 0, "CONDITIONAL_REQUIRES_PREFLIGHT": 1, "BLOCKED": 2}
    candidates.sort(key=lambda item: (order[item["status"]], item["worker_id"] or ""))
    return {
        "schema_version": 1,
        "task_id": task.get("task_id", "unspecified"),
        "target_platform": target,
        "phase": task.get("phase", ""),
        "required_capabilities": required,
        "assignable_workers": [x["worker_id"] for x in candidates if x["status"] == "ELIGIBLE"],
        "conditional_workers": [x["worker_id"] for x in candidates if x["status"] == "CONDITIONAL_REQUIRES_PREFLIGHT"],
        "blocked_workers": [x["worker_id"] for x in candidates if x["status"] == "BLOCKED"],
        "candidates": candidates,
        "execution_started": False,
        "warning": "Placement only. No worker was contacted and no task was executed."
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--task", type=Path, required=True)
    parser.add_argument("--registry", type=Path, default=Path("factory/orchestration/worker-capability-matrix.json"))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        task = json.loads(args.task.read_text(encoding="utf-8"))
        registry = json.loads(args.registry.read_text(encoding="utf-8"))
        result = plan(task, registry)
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
