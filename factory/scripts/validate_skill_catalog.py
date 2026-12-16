"""Fail-closed validation for the shared Lume Factory skill catalog."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

CATALOG_PATH = Path(__file__).resolve().parents[1] / "knowledge" / "skill-catalog.json"
ID_RE = re.compile(r"^[a-z][a-z0-9_]*(?:\.[a-z0-9_]+)+$")
STATUSES = {"discovered", "evaluated", "validated", "available", "blocked", "planned", "retired"}
EXECUTIONS = {"connected_integration", "repository_code", "sandbox", "github_actions_or_local_runner", "physical_device"}
REQUIRED_SKILL_FIELDS = {
    "id", "category", "status", "capability", "execution", "cost",
    "network", "external_code_transfer", "source", "evidence", "limitations",
}


def validate_catalog(catalog: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(catalog, dict):
        return ["catalog must be an object"]
    version = catalog.get("catalog_version")
    if type(version) is not int or version != 1:
        errors.append("catalog_version must be integer 1 (boolean is not accepted)")
    if catalog.get("repository") != "welington118/Lume2-Launcher":
        errors.append("repository is outside the authorized Lume repository")
    policy = catalog.get("policy")
    if not isinstance(policy, dict):
        errors.append("policy must be an object")
    else:
        required_policy = {
            "default_cost": "zero",
            "external_code_transfer": "requires_explicit_authorization",
            "secrets_allowed": False,
            "production_credentials_allowed": False,
            "write_scope": "dev/**",
            "pull_requests": "draft_only",
            "auto_merge": False,
            "auto_publish": False,
            "untrusted_code_execution": "blocked_until_isolated_sandbox_verified",
            "allowed_technology_models": [
                "open_source_free_to_use_and_operate",
                "self_hosted_free_software",
                "perpetual_license_without_mandatory_subscription"
            ],
            "paid_services_allowed": False,
            "paid_api_allowed": False,
            "mandatory_subscription_allowed": False,
            "usage_based_billing_allowed": False,
            "required_license_evidence": [
                "exact_spdx_or_vendor_license",
                "version_or_immutable_commit",
                "commercial_use_rights_when_applicable",
                "redistribution_and_notice_obligations"
            ],
            "perpetual_license_exception": "proprietary_software_only_if_legitimate_perpetual_license_has_no_mandatory_subscription_or_renewal",
            "operating_cost": "zero_required_cost",
        }
        required_policy.update({
            "paid_services_allowed": False,
            "paid_api_allowed": False,
            "mandatory_subscription_allowed": False,
            "usage_based_billing_allowed": False,
            "operating_cost": "zero_required_cost",
            "perpetual_license_exception": "proprietary_software_only_if_legitimate_perpetual_license_has_no_mandatory_subscription_or_renewal",
        })
        for key, expected in required_policy.items():
            if policy.get(key) != expected or type(expected) is bool and type(policy.get(key)) is not bool:
                errors.append(f"policy.{key} must be {expected!r}")
        protected = policy.get("protected_branches")
        if not isinstance(protected, list) or not all(isinstance(item, str) for item in protected) or not {"main", "master", "PLAY"}.issubset(protected):
            errors.append("policy.protected_branches must protect main, master, and PLAY")
    skills = catalog.get("skills")
    if not isinstance(skills, list) or not skills:
        return errors + ["skills must be a non-empty array"]
    seen: set[str] = set()
    for index, skill in enumerate(skills):
        prefix = f"skills[{index}]"
        if not isinstance(skill, dict):
            errors.append(f"{prefix} must be an object")
            continue
        missing = REQUIRED_SKILL_FIELDS - set(skill)
        if missing:
            errors.append(f"{prefix} missing fields: {', '.join(sorted(missing))}")
            continue
        skill_id = skill["id"]
        if not isinstance(skill_id, str) or not ID_RE.fullmatch(skill_id):
            errors.append(f"{prefix}.id is invalid")
        elif skill_id in seen:
            errors.append(f"duplicate skill id: {skill_id}")
        else:
            seen.add(skill_id)
        status = skill["status"]
        if not isinstance(status, str) or status not in STATUSES:
            errors.append(f"{prefix}.status is invalid")
        execution = skill["execution"]
        if not isinstance(execution, str) or execution not in EXECUTIONS:
            errors.append(f"{prefix}.execution is invalid")
        for field in ("category", "capability", "source", "cost"):
            if not isinstance(skill[field], str) or not skill[field].strip():
                errors.append(f"{prefix}.{field} must be a non-empty string")
        if type(skill["network"]) is not bool or type(skill["external_code_transfer"]) is not bool:
            errors.append(f"{prefix}.network and external_code_transfer must be booleans")
        if not isinstance(skill["evidence"], list) or any(not isinstance(item, str) or not item.strip() for item in skill["evidence"]):
            errors.append(f"{prefix}.evidence must be an array of non-empty strings")
        if not isinstance(skill["limitations"], list) or not skill["limitations"] or any(not isinstance(item, str) or not item.strip() for item in skill["limitations"]):
            errors.append(f"{prefix}.limitations must be a non-empty array of non-empty strings")
        if status == "available" and isinstance(skill["evidence"], list) and not skill["evidence"]:
            errors.append(f"{prefix}: available skills require evidence")
        if execution == "sandbox" and status == "available":
            errors.append(f"{prefix}: sandbox skills cannot be available without a separate runtime attestation")
        if skill["external_code_transfer"] is True and (not isinstance(policy, dict) or policy.get("external_code_transfer") != "requires_explicit_authorization"):
            errors.append(f"{prefix}: external code transfer policy is unsafe")
    return errors


def main() -> int:
    try:
        catalog = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"catalog load failed: {exc}")
        return 2
    errors = validate_catalog(catalog)
    if errors:
        for error in errors:
            print(f"ERROR: {error}")
        return 1
    print(f"OK: validated {len(catalog['skills'])} skill entries")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
