#!/usr/bin/env python3
"""Create a bounded repair PLAN from validated evidence; never execute or edit code."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path, PurePosixPath

SHA40 = re.compile(r"^[a-fA-F0-9]{40}$")
SHA64 = re.compile(r"^[a-fA-F0-9]{64}$")
IDENTIFIER = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
PROTECTED = {"main", "PLAY"}

def _validate_path(value):
    if not isinstance(value, str) or not value or "\\" in value:
        raise ValueError("allowed paths must be non-empty POSIX relative paths")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise ValueError("path traversal or absolute path is forbidden")
    normalized = path.as_posix()
    if not (normalized.startswith("factory/") or normalized.startswith("isolated-workspaces/")):
        raise ValueError("path is outside permitted repair roots")
    if normalized.startswith(".github/") or normalized in PROTECTED:
        raise ValueError("protected path is forbidden")
    return normalized

def validate_request(data):
    if not isinstance(data, dict):
        raise ValueError("request must be a JSON object")
    required = {"schema_version", "failure_id", "attempt_number", "max_attempts", "baseline_commit",
                "evidence_sha256", "diagnosis", "allowed_paths", "targeted_test_ids",
                "regression_suite_ids", "independent_verifier"}
    if set(data) != required:
        raise ValueError("request fields do not match the strict contract")
    if data["schema_version"] != 1 or data["max_attempts"] != 2:
        raise ValueError("unsupported schema or attempt policy")
    if not isinstance(data["failure_id"], str) or not IDENTIFIER.fullmatch(data["failure_id"]):
        raise ValueError("invalid failure_id")
    if type(data["attempt_number"]) is not int or data["attempt_number"] not in (1, 2):
        raise ValueError("attempt_number must be 1 or 2")
    if not isinstance(data["baseline_commit"], str) or not SHA40.fullmatch(data["baseline_commit"]):
        raise ValueError("baseline_commit must be a full 40-character SHA")
    if not isinstance(data["evidence_sha256"], str) or not SHA64.fullmatch(data["evidence_sha256"]):
        raise ValueError("evidence_sha256 must be a SHA-256 digest")
    diagnosis = data["diagnosis"]
    if diagnosis != {"classification": "SOURCE_OR_TEST_FAILURE", "status": "DIAGNOSIS_ONLY", "repair_plan_allowed": True}:
        raise ValueError("only a source/test diagnosis explicitly allowing plan preparation is accepted")
    paths = data["allowed_paths"]
    if not isinstance(paths, list) or not paths:
        raise ValueError("at least one allowed path is required")
    normalized = [_validate_path(x) for x in paths]
    if len(set(normalized)) != len(normalized):
        raise ValueError("duplicate allowed paths are forbidden")
    for key in ("targeted_test_ids", "regression_suite_ids"):
        values = data[key]
        if not isinstance(values, list) or not values:
            raise ValueError(key + " must be a non-empty list")
        if any(not isinstance(x, str) or not IDENTIFIER.fullmatch(x) for x in values):
            raise ValueError(key + " contains an invalid identifier")
        if len(set(values)) != len(values):
            raise ValueError(key + " contains duplicates")
    verifier = data["independent_verifier"]
    if not isinstance(verifier, dict) or set(verifier) != {"verifier_id", "role"}:
        raise ValueError("independent_verifier must contain exactly verifier_id and role")
    if not isinstance(verifier["verifier_id"], str) or not verifier["verifier_id"].strip() or len(verifier["verifier_id"]) > 128:
        raise ValueError("invalid verifier_id")
    if verifier["role"] != "independent-reviewer":
        raise ValueError("independent verifier role is required")
    return normalized

def create_plan(data):
    paths = validate_request(data)
    return {
        "schema_version": 1,
        "failure_id": data["failure_id"],
        "attempt_number": data["attempt_number"],
        "max_attempts": 2,
        "baseline_commit": data["baseline_commit"].lower(),
        "evidence_sha256": data["evidence_sha256"].lower(),
        "diagnosis": data["diagnosis"]["classification"],
        "allowed_paths": paths,
        "targeted_test_ids": data["targeted_test_ids"],
        "regression_suite_ids": data["regression_suite_ids"],
        "independent_verifier": data["independent_verifier"],
        "required_gates": ["pre_change_snapshot", "minimal_diff", "targeted_tests", "full_regression",
                           "independent_review", "preserve_success_and_failure_reports"],
        "execution_started": False,
        "source_modified": False,
        "tests_executed": False,
        "worker_contacted": False,
        "merge_or_release": False,
        "status": "PLANNED_NOT_EXECUTED",
        "next_step": "A separately approved isolated executor must re-check the durable attempt ledger, sandbox policy and baseline before acting."
    }

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("request", type=Path)
    args = parser.parse_args(argv)
    try:
        request = json.loads(args.request.read_text(encoding="utf-8"))
        plan = create_plan(request)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print("REPAIR_PLAN_BLOCKED: " + str(exc), file=sys.stderr)
        return 2
    print(json.dumps(plan, indent=2, ensure_ascii=False))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
