#!/usr/bin/env python3
"""Classify structured CI evidence without executing commands or applying repairs."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ALLOWED_TOP = {"schema_version", "run_id", "job_id", "conclusion", "steps", "logs_available", "log_excerpt", "target"}
PATTERNS = [
    ("MISSING_CAPABILITY", re.compile(r"(sdk (location )?not found|unable to locate sdk|no connected devices|device offline|avd.*not found|xcode.*not installed|toolchain.*not found)", re.I)),
    ("LICENSE_BLOCKER", re.compile(r"(license (not found|missing|incompatible)|unlicensed|licensee.*unknown|spdx.*unknown|non.?commercial|field.of.use)", re.I)),
    ("DEPENDENCY_OR_TOOLCHAIN", re.compile(r"(could not resolve|dependency resolution failed|package .* not found|no matching distribution|could not find .* artifact|gradle.*distribution.*failed)", re.I)),
    ("INFRASTRUCTURE", re.compile(r"(runner.*(lost|unavailable|offline)|failed to provision|capacity.*(unavailable|exceeded)|service unavailable|gateway timeout|connection reset|rate limit)", re.I)),
    ("SOURCE_OR_TEST_FAILURE", re.compile(r"(compilation failed|error: .*\.kt|: error [A-Z0-9]+:|assertionerror|assertion failed|tests? failed|failure in .*test)", re.I)),
]

def validate_evidence(data):
    if not isinstance(data, dict):
        raise ValueError("evidence must be a JSON object")
    extra = set(data) - ALLOWED_TOP
    if extra:
        raise ValueError("unsupported fields: " + ", ".join(sorted(extra)))
    if data.get("schema_version") != 1:
        raise ValueError("schema_version must equal 1")
    for key in ("run_id", "job_id"):
        value = data.get(key)
        if not isinstance(value, (str, int)) or isinstance(value, bool) or not str(value).strip():
            raise ValueError(key + " must be a non-empty string or integer")
    if data.get("conclusion") not in {"failure", "cancelled", "timed_out", "success", "unknown"}:
        raise ValueError("unsupported conclusion")
    if not isinstance(data.get("logs_available"), bool):
        raise ValueError("logs_available must be boolean")
    steps = data.get("steps")
    if steps is not None:
        if not isinstance(steps, list) or any(not isinstance(x, dict) for x in steps):
            raise ValueError("steps must be null or an array of objects")
        for step in steps:
            if set(step) - {"name", "conclusion", "status"}:
                raise ValueError("step contains unsupported fields")
    excerpt = data.get("log_excerpt", "")
    if not isinstance(excerpt, str) or len(excerpt) > 20000:
        raise ValueError("log_excerpt must be text up to 20000 characters")
    target = data.get("target", {})
    if not isinstance(target, dict) or set(target) - {"platform", "os_version", "sdk", "device"}:
        raise ValueError("target contains unsupported fields")
    return data

def classify(data):
    validate_evidence(data)
    if data["conclusion"] == "success":
        return {"classification":"NO_FAILURE_REPORTED","status":"OBSERVED_SUCCESS","repair_plan_allowed":False,
                "next_action":"Retain evidence; do not create a repair attempt."}
    steps = data.get("steps")
    excerpt = data.get("log_excerpt", "")
    if steps is None and not data["logs_available"] and not excerpt:
        return {"classification":"INSUFFICIENT_EVIDENCE","status":"BLOCKED_NO_DIAGNOSTIC_EVIDENCE",
                "repair_plan_allowed":False,"next_action":"Retry evidence retrieval or inspect GitHub Actions service/run metadata; do not modify source."}
    text_blob = excerpt + "\n" + "\n".join(
        " ".join(str(step.get(k, "")) for k in ("name", "conclusion", "status")) for step in (steps or [])
    )
    for category, pattern in PATTERNS:
        if pattern.search(text_blob):
            allowed = category in {"SOURCE_OR_TEST_FAILURE"}
            return {"classification":category,"status":"DIAGNOSIS_ONLY",
                    "repair_plan_allowed":allowed,
                    "next_action":("Permit a separate reviewed component to prepare an isolated repair plan; no patch execution or test run is started here."
                                   if allowed else "Resolve the identified blocker and collect fresh evidence; do not patch application source.") }
    if steps is None:
        return {"classification":"INCOMPLETE_RUN_EVIDENCE","status":"BLOCKED_INCOMPLETE_EVIDENCE",
                "repair_plan_allowed":False,"next_action":"Retrieve complete job steps and logs before assigning a cause."}
    failed = [s for s in steps if s.get("conclusion") == "failure"]
    if failed:
        return {"classification":"UNCLASSIFIED_STEP_FAILURE","status":"BLOCKED_NEEDS_REVIEW",
                "repair_plan_allowed":False,"next_action":"Inspect the failing step's complete logs and classify manually; no automatic patch."}
    return {"classification":"UNDETERMINED","status":"BLOCKED_NEEDS_REVIEW",
            "repair_plan_allowed":False,"next_action":"Collect more evidence; do not infer a source defect from the workflow conclusion alone."}

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    args = parser.parse_args(argv)
    try:
        data = json.loads(args.evidence.read_text(encoding="utf-8"))
        result = classify(data)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print("INVALID_EVIDENCE: " + str(exc), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
