#!/usr/bin/env python3
"""Dependency-free structural checks for unified multiplatform project manifests."""
from __future__ import annotations
import argparse
import json
import re
import sys
from pathlib import Path

PROJECT_ID = re.compile(r"^[a-z][a-z0-9-]{1,47}$")
ROLES = {"primary", "secondary", "companion"}
TRANSPORTS = {"in_process", "local_database", "https_api", "bluetooth", "platform_bridge", "file_exchange"}


def validate(data: dict) -> list[str]:
    errors = []
    if data.get("schema_version") != 1:
        errors.append("schema_version must be 1")
    if not isinstance(data.get("project_id"), str) or not PROJECT_ID.fullmatch(data["project_id"]):
        errors.append("project_id is invalid")
    if not isinstance(data.get("display_name"), str) or not data["display_name"].strip():
        errors.append("display_name is required")
    spec = data.get("product_spec")
    if not isinstance(spec, dict):
        errors.append("product_spec is required")
    else:
        for key in ("summary", "features", "acceptance_criteria"):
            if key not in spec or not spec[key]:
                errors.append(f"product_spec.{key} is required")
    core = data.get("shared_core")
    if not isinstance(core, dict) or not core.get("modules") or not isinstance(core.get("contracts"), list):
        errors.append("shared_core requires modules and contracts")
    targets = data.get("platform_targets")
    if not isinstance(targets, list) or not targets:
        errors.append("platform_targets must be a non-empty list")
        targets = []
    ids = []
    for index, target in enumerate(targets):
        if not isinstance(target, dict):
            errors.append(f"platform_targets[{index}] must be an object")
            continue
        pid = target.get("platform_id")
        if not isinstance(pid, str) or not pid.strip():
            errors.append(f"platform_targets[{index}].platform_id is required")
        else:
            ids.append(pid)
        if target.get("role") not in ROLES:
            errors.append(f"platform_targets[{index}].role is invalid")
        for key in ("ui_adapter", "validation_profile"):
            if not isinstance(target.get(key), str) or not target[key].strip():
                errors.append(f"platform_targets[{index}].{key} is required")
        if not isinstance(target.get("package_formats"), list) or not target["package_formats"]:
            errors.append(f"platform_targets[{index}].package_formats must be non-empty")
    if len(ids) != len(set(ids)):
        errors.append("platform_targets contains duplicate platform_id")
    if sum(1 for t in targets if isinstance(t, dict) and t.get("role") == "primary") != 1:
        errors.append("exactly one primary target is required")
    services = data.get("shared_services", [])
    if not isinstance(services, list):
        errors.append("shared_services must be a list")
    else:
        for index, service in enumerate(services):
            if not isinstance(service, dict) or service.get("transport") not in TRANSPORTS:
                errors.append(f"shared_services[{index}] has invalid transport")
    policy = data.get("delivery_policy")
    if not isinstance(policy, dict) or policy.get("independent_packages") is not True or policy.get("isolated_signing") is not True or policy.get("release_automation") is not False:
        errors.append("delivery_policy must isolate packages/signing and disable release automation")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("manifest", nargs="?", type=Path, default=Path("factory/projects/unified-example.json"))
    args = parser.parse_args()
    try:
        data = json.loads(args.manifest.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    errors = validate(data) if isinstance(data, dict) else ["manifest root must be an object"]
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(f"OK: {data['project_id']} — {len(data['platform_targets'])} platform targets")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
