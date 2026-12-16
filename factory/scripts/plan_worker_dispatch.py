#!/usr/bin/env python3
"""Plan worker placement from task contracts and supplied trust/capacity claims; never dispatches."""
from __future__ import annotations
import argparse, json, sys
from datetime import datetime, timezone
from pathlib import Path
from factory.scripts.validate_execution_contracts import ContractError, validate_task_envelope

TRUST_READY = "READY_FOR_TASK"
TRUST_QUARANTINED = "QUARANTINED"

def _timestamp(value, label):
    if not isinstance(value, str):
        raise ValueError(f"{label} must be an ISO-8601 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{label} must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"{label} must include a timezone")
    return parsed

def _worker_result(worker, task, now):
    worker_id = worker.get("worker_id", "unknown")
    reasons = []
    if worker.get("trust_state") == TRUST_QUARANTINED:
        reasons.append("worker_quarantined")
    elif worker.get("trust_state") != TRUST_READY:
        reasons.append("worker_not_ready_for_task")
    attestation = worker.get("attestation")
    if not isinstance(attestation, dict) or attestation.get("verified") is not True:
        reasons.append("attestation_not_verified")
    else:
        try:
            expiry = _timestamp(attestation.get("expires_at"), f"{worker_id}.attestation.expires_at")
            task_expiry = _timestamp(task.get("expires_at"), "task.expires_at")
            if expiry <= now or expiry < task_expiry:
                reasons.append("attestation_expired")
        except ValueError:
            reasons.append("attestation_expiry_invalid")
        if not isinstance(attestation.get("reference"), str) or not attestation["reference"].strip():
            reasons.append("attestation_reference_missing")

    capacity = worker.get("capacity", {})
    if not isinstance(capacity, dict):
        raise ValueError(f"{worker_id}.capacity must be an object")
    limits = task["limits"]
    for field, required in (("max_runtime_seconds", limits["runtime_seconds"]),
                            ("max_output_bytes", limits["output_bytes"])):
        value = capacity.get(field)
        if type(value) is not int or value < required:
            reasons.append("insufficient_" + field)
    slots = capacity.get("available_slots")
    if type(slots) is not int or slots < 1:
        reasons.append("no_available_capacity")

    target = task["target"]["platform"]
    task_type = task["task_type"]
    capabilities = set(worker.get("capabilities", []))
    conditional = set(worker.get("conditional_capabilities", []))
    runtimes = set(worker.get("target_runtime", []))
    native_builds = set(worker.get("native_build_targets", []))
    conditional_builds = set(worker.get("conditional_build_targets", []))
    conditions = []

    required_role = {"SPECIFY": "architect", "GENERATE": "implementer", "SECURITY_REVIEW": "reviewer"}.get(task_type)
    required_capability = {"STATIC_CHECKS": "portable-static-analysis", "UNIT_TESTS": "shared-core-tests"}.get(task_type)
    if required_role and required_role not in set(worker.get("roles", [])):
        reasons.append("missing_role:" + required_role)
    if required_capability:
        if required_capability in conditional:
            conditions.append("conditional_capability:" + required_capability)
        elif required_capability not in capabilities:
            reasons.append("missing_capability:" + required_capability)
    elif task_type == "BUILD":
        if target in conditional_builds:
            conditions.append("conditional_build_target:" + target)
        elif target not in native_builds:
            reasons.append("missing_native_build_target:" + target)
    elif task_type == "DEVICE_TESTS":
        if target not in runtimes:
            reasons.append("matching_target_runtime_missing:" + target)
        if target in runtimes and "device-tester" not in set(worker.get("roles", [])):
            reasons.append("device_tester_role_missing")
    elif task_type == "PACKAGE":
        reasons.append("package_tasks_require_separate_release_policy_review")

    if reasons:
        status = "BLOCKED"
    elif conditions:
        status = "CONDITIONAL_REQUIRES_PREFLIGHT"
    else:
        status = "ELIGIBLE"

    return {
        "worker_id": worker_id,
        "status": status,
        "reasons": sorted(set(reasons)),
        "conditions": sorted(set(conditions)),
        "available_slots": slots if type(slots) is int else 0,
        "target_runtime_match": target in runtimes,
    }

def plan_dispatch(data, now=None):
    if not isinstance(data, dict) or data.get("schema_version") != 1:
        raise ValueError("dispatch input schema_version must be 1")
    task = data.get("task_envelope")
    validate_task_envelope(task)
    workers = data.get("workers")
    if not isinstance(workers, list):
        raise ValueError("workers must be an array")
    if now is None:
        now = datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise ValueError("planning time must include a timezone")
    issued = _timestamp(task["issued_at"], "task.issued_at")
    expires = _timestamp(task["expires_at"], "task.expires_at")
    if issued > now or expires <= now:
        raise ValueError("task envelope is not currently valid")
    seen_ids = set()
    for worker in workers:
        if not isinstance(worker, dict):
            raise ValueError("each worker must be an object")
        worker_id = worker.get("worker_id")
        if not isinstance(worker_id, str) or not worker_id:
            raise ValueError("every worker needs a non-empty worker_id")
        if worker_id in seen_ids:
            raise ValueError("duplicate worker_id: " + worker_id)
        seen_ids.add(worker_id)
        for field in ("capabilities", "conditional_capabilities", "target_runtime", "native_build_targets", "conditional_build_targets", "roles"):
            values = worker.get(field, [])
            if not isinstance(values, list) or not all(isinstance(value, str) and value for value in values):
                raise ValueError(f"{worker_id}.{field} must be an array of non-empty strings")
    candidates = [_worker_result(worker, task, now) for worker in workers]
    order = {"ELIGIBLE": 0, "CONDITIONAL_REQUIRES_PREFLIGHT": 1, "BLOCKED": 2}
    candidates.sort(key=lambda item: (order[item["status"]], -item["available_slots"], item["worker_id"]))
    eligible = [item["worker_id"] for item in candidates if item["status"] == "ELIGIBLE"]
    conditional = [item["worker_id"] for item in candidates if item["status"] == "CONDITIONAL_REQUIRES_PREFLIGHT"]
    return {
        "schema_version": 1,
        "task_id": task["task_id"],
        "source_commit": task["source_commit"],
        "target_platform": task["target"]["platform"],
        "recommended_worker": eligible[0] if eligible else None,
        "eligible_workers": eligible,
        "conditional_workers": conditional,
        "blocked_workers": [item["worker_id"] for item in candidates if item["status"] == "BLOCKED"],
        "candidates": candidates,
        "dispatch_started": False,
        "worker_contacted": False,
        "code_executed": False,
        "auto_merge_or_release": False,
        "warning": "Plan only. Attestation claims are inputs, not cryptographically verified by this offline planner. No worker was contacted or task dispatched."
    }

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        data = json.loads(args.input.read_text(encoding="utf-8"))
        result = plan_dispatch(data)
    except (OSError, json.JSONDecodeError, ValueError, ContractError) as exc:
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
