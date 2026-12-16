"""Classify GitHub Actions jobs without guessing from missing logs.

Input: one GitHub Actions job JSON object on stdin.
This tool performs no network calls and never treats missing steps as success.
"""
from __future__ import annotations

import json
import sys
from typing import Any


def classify_job(job: Any) -> dict[str, Any]:
    if not isinstance(job, dict):
        return {"classification": "INVALID_INPUT", "reason": "job must be a JSON object"}
    status = job.get("status")
    conclusion = job.get("conclusion")
    runner_id = job.get("runner_id")
    runner_name = job.get("runner_name")
    steps = job.get("steps")
    if steps is None:
        steps = []
    if not isinstance(steps, list):
        return {"classification": "INVALID_INPUT", "reason": "steps must be an array or null"}

    no_runner = runner_id in (None, 0) and not (isinstance(runner_name, str) and runner_name.strip())
    if no_runner and not steps:
        if status in {"queued", "waiting", "requested", "pending", "in_progress"}:
            return {
                "classification": "WAITING_FOR_RUNNER",
                "reason": "no runner is assigned and no steps have started",
                "execution_verified": False,
            }
        if status == "completed":
            return {
                "classification": "RUNNER_NOT_ALLOCATED",
                "reason": "job completed without an assigned runner or executed steps",
                "reported_conclusion": conclusion,
                "execution_verified": False,
            }

    if not steps:
        return {
            "classification": "INSUFFICIENT_EVIDENCE",
            "reason": "no step data is available; execution outcome cannot be established",
            "reported_conclusion": conclusion,
            "execution_verified": False,
        }

    failed_steps = [
        step.get("name", "unnamed step")
        for step in steps
        if isinstance(step, dict) and step.get("conclusion") == "failure"
    ]
    if failed_steps:
        return {
            "classification": "STEP_FAILURE",
            "reason": "one or more executed steps failed",
            "failed_steps": failed_steps,
            "execution_verified": True,
        }

    all_steps_success = all(
        isinstance(step, dict) and step.get("conclusion") == "success"
        for step in steps
    )
    if status == "completed" and conclusion == "success" and all_steps_success:
        return {
            "classification": "PASSED",
            "reason": "job and every reported step completed successfully",
            "execution_verified": True,
        }

    return {
        "classification": "INCOMPLETE_OR_NON_SUCCESS",
        "reason": "steps exist, but the job is not a fully successful completed run",
        "reported_conclusion": conclusion,
        "execution_verified": True,
    }


def main() -> int:
    try:
        job = json.load(sys.stdin)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        print(json.dumps({"classification": "INVALID_INPUT", "reason": str(exc)}))
        return 2
    result = classify_job(job)
    print(json.dumps(result, sort_keys=True))
    return 0 if result["classification"] == "PASSED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
