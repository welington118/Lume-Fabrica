"""Allowlisted, read-only worker for local Lume Factory diagnostics.

This is not a sandbox or an autonomous agent. It reads only the two fixed
factory knowledge JSON files, or classifies a supplied Actions job object.
It never accepts paths, commands, URLs, code, or write instructions.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
KNOWLEDGE_DIR = SCRIPT_DIR.parent / "knowledge"
ALLOWED_OPERATIONS = {"catalog_audit", "profile_audit", "job_classify"}
MAX_REQUEST_BYTES = 1_048_576


def parse_request(raw: str) -> Any:
    """Parse one bounded JSON request and reject duplicate keys at any depth."""
    if not isinstance(raw, str) or len(raw.encode("utf-8")) > MAX_REQUEST_BYTES:
        raise ValueError("request exceeds the 1 MiB limit or is not text")

    def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    return json.loads(raw, object_pairs_hook=unique_object)


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def run_request(request: Any) -> dict[str, Any]:
    if not isinstance(request, dict):
        return _result("rejected", "request must be a JSON object")
    if set(request) - {"operation", "payload"}:
        return _result("rejected", "request contains unsupported fields")
    operation = request.get("operation")
    if not isinstance(operation, str) or operation not in ALLOWED_OPERATIONS:
        return _result("rejected", "operation is not allowlisted")
    if operation in {"catalog_audit", "profile_audit"} and "payload" in request:
        return _result("rejected", "file audit operations do not accept caller-supplied paths or payloads")

    try:
        if operation == "catalog_audit":
            from validate_skill_catalog import validate_catalog
            document = _load_json(KNOWLEDGE_DIR / "skill-catalog.json")
            errors = validate_catalog(document)
            details = {"skill_count": len(document.get("skills", [])) if isinstance(document, dict) else 0}
        elif operation == "profile_audit":
            from validate_agent_profiles import validate_profiles
            catalog = _load_json(KNOWLEDGE_DIR / "skill-catalog.json")
            profiles = _load_json(KNOWLEDGE_DIR / "agent-profiles.json")
            skill_ids = {
                item.get("id") for item in catalog.get("skills", [])
                if isinstance(item, dict) and isinstance(item.get("id"), str)
            } if isinstance(catalog, dict) else set()
            errors = validate_profiles(profiles, skill_ids)
            profile_items = profiles.get("profiles", []) if isinstance(profiles, dict) else []
            details = {
                "profile_count": len(profile_items) if isinstance(profile_items, list) else 0,
                "all_profiles_not_connected": isinstance(profile_items, list) and all(
                    isinstance(item, dict) and item.get("runtime_status") == "not_connected"
                    for item in profile_items
                ),
            }
        else:
            from classify_actions_job import classify_job
            payload = request.get("payload")
            if not isinstance(payload, dict):
                return _result("rejected", "job_classify requires a JSON object payload")
            classification = classify_job(payload)
            return _result("completed", "job metadata classified", {
                "classification": classification,
                "execution_verified": classification.get("execution_verified", False),
            })
    except (OSError, json.JSONDecodeError, ImportError, TypeError, AttributeError) as exc:
        return _result("error", f"read-only audit failed: {type(exc).__name__}: {exc}")

    return _result("completed" if not errors else "validation_failed",
                   "validation completed" if not errors else "validation reported errors",
                   {**details, "errors": errors})


def _result(status: str, message: str, details: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "status": status,
        "message": message,
        "details": details or {},
        "execution_started": False,
        "execution_allowed": False,
        "write_performed": False,
        "network_used": False,
        "subprocess_used": False,
    }


def main() -> int:
    try:
        request = parse_request(sys.stdin.read(MAX_REQUEST_BYTES + 1))
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
        print(json.dumps(_result("rejected", f"invalid JSON: {exc}"), sort_keys=True))
        return 2
    result = run_request(request)
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return 0 if result["status"] == "completed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
