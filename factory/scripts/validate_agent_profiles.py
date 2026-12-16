"""Validation for declarative Lume Factory agent role profiles."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

PROFILE_PATH = Path(__file__).resolve().parents[1] / "knowledge" / "agent-profiles.json"
REQUIRED = {"id", "title", "mission", "required_skills", "inputs", "outputs",
            "allowed_actions", "forbidden_actions", "evidence_required", "runtime_status"}
ALLOWED_RUNTIME = {"not_connected", "connected_unverified", "available"}


def validate_profiles(document: Any, skill_ids: set[str]) -> list[str]:
    errors: list[str] = []
    if not isinstance(document, dict):
        return ["profiles document must be an object"]
    if type(document.get("schema_version")) is not int or document.get("schema_version") != 1:
        errors.append("schema_version must be integer 1")
    policy = document.get("policy")
    if not isinstance(policy, dict):
        errors.append("policy must be an object")
    else:
        if policy.get("runtime_status") != "not_connected_until_runtime_attested":
            errors.append("policy must prevent unverified agents from appearing connected")
        if policy.get("profile_definitions_are_not_live_agents") is not True:
            errors.append("profile definitions must not be represented as live agents")
        if policy.get("shared_repository") != "welington118/Lume2-Launcher":
            errors.append("shared_repository is outside the authorized repository")
        if policy.get("write_scope") != "dev/**" or policy.get("pull_request_mode") != "draft_only":
            errors.append("write scope must be dev/** and PR mode draft_only")
        forbidden = policy.get("forbidden_actions")
        if not isinstance(forbidden, list) or not {
            "read_or_modify_secrets", "change_runner_or_billing_settings",
            "write_protected_branches", "merge_pull_requests", "publish_apks",
            "sign_production_artifacts",
        }.issubset(forbidden):
            errors.append("policy is missing mandatory forbidden actions")
    profiles = document.get("profiles")
    if not isinstance(profiles, list) or not profiles:
        return errors + ["profiles must be a non-empty array"]
    seen: set[str] = set()
    for index, profile in enumerate(profiles):
        prefix = f"profiles[{index}]"
        if not isinstance(profile, dict):
            errors.append(f"{prefix} must be an object")
            continue
        missing = REQUIRED - set(profile)
        if missing:
            errors.append(f"{prefix} missing fields: {', '.join(sorted(missing))}")
            continue
        role_id = profile["id"]
        if not isinstance(role_id, str) or not role_id or role_id in seen:
            errors.append(f"{prefix}.id must be a unique non-empty string")
        else:
            seen.add(role_id)
        for field in ("title", "mission"):
            if not isinstance(profile[field], str) or not profile[field].strip():
                errors.append(f"{prefix}.{field} must be a non-empty string")
        for field in ("required_skills", "inputs", "outputs", "allowed_actions", "forbidden_actions", "evidence_required"):
            value = profile[field]
            if not isinstance(value, list) or not value or any(not isinstance(item, str) or not item.strip() for item in value):
                errors.append(f"{prefix}.{field} must be a non-empty array of strings")
        required_skills = profile["required_skills"]
        if isinstance(required_skills, list):
            unknown = set(required_skills) - skill_ids
            if unknown:
                errors.append(f"{prefix} references unknown skills: {', '.join(sorted(unknown))}")
        if profile["runtime_status"] not in ALLOWED_RUNTIME:
            errors.append(f"{prefix}.runtime_status is invalid")
        if profile["runtime_status"] == "available":
            errors.append(f"{prefix}: available requires a separate runtime attestation and cannot be declared in this profile file")
        if isinstance(profile["allowed_actions"], list) and isinstance(profile["forbidden_actions"], list):
            overlap = set(profile["allowed_actions"]) & set(profile["forbidden_actions"])
            if overlap:
                errors.append(f"{prefix} action is both allowed and forbidden: {', '.join(sorted(overlap))}")
    return errors


def main() -> int:
    try:
        root = Path(__file__).resolve().parents[1]
        profiles = json.loads(PROFILE_PATH.read_text(encoding="utf-8"))
        catalog = json.loads((root / "knowledge" / "skill-catalog.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"load failed: {exc}")
        return 2
    skill_ids = {item.get("id") for item in catalog.get("skills", []) if isinstance(item, dict) and isinstance(item.get("id"), str)}
    errors = validate_profiles(profiles, skill_ids)
    if errors:
        for error in errors:
            print(f"ERROR: {error}")
        return 1
    print(f"OK: validated {len(profiles['profiles'])} declarative agent profiles")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
