#!/usr/bin/env python3
"""Fail-closed validation for the Lume Factory skill registry (stdlib only)."""
from __future__ import annotations
import argparse
import json
import re
import sys
from datetime import date
from pathlib import Path
from urllib.parse import urlparse

SHA_RE = re.compile(r"^(?:[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")
SPDX_RE = re.compile(r"^[A-Za-z0-9.+-]+$")
KNOWN_SPDX_IDS = {"0BSD", "AGPL-3.0-only", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause",
                   "CC0-1.0", "EPL-2.0", "GPL-2.0-only", "GPL-2.0-or-later",
                   "GPL-3.0-only", "GPL-3.0-or-later", "ISC", "LGPL-2.1-only",
                   "LGPL-3.0-only", "MIT", "MPL-2.0", "Unlicense", "Zlib"}
ALLOWED_STATUS = {"DISCOVERED", "REVIEW_REQUIRED", "VALIDATED", "AVAILABLE",
                  "BLOCKED_LICENSE_REVIEW", "BLOCKED_COMPATIBILITY", "REVOKED"}
MAX_VERIFICATION_AGE_DAYS = 90


def _https(value: object) -> bool:
    if not isinstance(value, str):
        return False
    parsed = urlparse(value)
    return parsed.scheme == "https" and bool(parsed.netloc)


def _safe_relative_path(value: object) -> bool:
    if not isinstance(value, str) or not value:
        return False
    path = Path(value)
    return not path.is_absolute() and ".." not in path.parts and "\\" not in value and "\x00" not in value


def validate_registry(data: object, today: date | None = None) -> list[str]:
    today = today or date.today()
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["registry: root must be an object"]
    if data.get("schema_version") != 1:
        errors.append("registry: schema_version must be 1")
    if not isinstance(data.get("policy_version"), str) or not data["policy_version"].strip():
        errors.append("registry: policy_version is required")
    skills = data.get("skills")
    if not isinstance(skills, list):
        return errors + ["registry: skills must be an array"]

    seen: set[str] = set()
    for index, skill in enumerate(skills):
        prefix = f"skills[{index}]"
        if not isinstance(skill, dict):
            errors.append(f"{prefix}: must be an object")
            continue
        required = ("id", "version", "description", "platforms", "capabilities",
                    "license_spdx", "source_url", "release_tag", "source_commit",
                    "verified_at", "evidence_urls", "compatibility", "security_review",
                    "tests", "execution", "status")
        for key in required:
            if key not in skill:
                errors.append(f"{prefix}: missing {key}")
        skill_id = skill.get("id")
        if not isinstance(skill_id, str) or not ID_RE.fullmatch(skill_id):
            errors.append(f"{prefix}: invalid id")
        elif skill_id in seen:
            errors.append(f"{prefix}: duplicate id {skill_id}")
        else:
            seen.add(skill_id)
        for key in ("version", "description", "release_tag"):
            if not isinstance(skill.get(key), str) or not skill[key].strip():
                errors.append(f"{prefix}: {key} must be non-empty")
        for key in ("platforms", "capabilities", "tests", "evidence_urls"):
            value = skill.get(key)
            if not isinstance(value, list) or not value:
                errors.append(f"{prefix}: {key} must be a non-empty array")
        if not isinstance(skill.get("license_spdx"), str) or (not SPDX_RE.fullmatch(skill.get("license_spdx", "")) or skill.get("license_spdx") not in KNOWN_SPDX_IDS):
            errors.append(f"{prefix}: missing or malformed SPDX license identifier")
        if not _https(skill.get("source_url")):
            errors.append(f"{prefix}: source_url must be HTTPS")
        if not SHA_RE.fullmatch(str(skill.get("source_commit", ""))):
            errors.append(f"{prefix}: source_commit must be an immutable 40/64-character SHA")
        for url in skill.get("evidence_urls", []) if isinstance(skill.get("evidence_urls"), list) else []:
            if not _https(url):
                errors.append(f"{prefix}: evidence URLs must use HTTPS")
        verified = skill.get("verified_at")
        try:
            verified_date = date.fromisoformat(verified)
            age = (today - verified_date).days
            if age < 0 or age > MAX_VERIFICATION_AGE_DAYS:
                errors.append(f"{prefix}: verification date is future or older than {MAX_VERIFICATION_AGE_DAYS} days")
        except (TypeError, ValueError):
            errors.append(f"{prefix}: verified_at must be YYYY-MM-DD")
        compatibility = skill.get("compatibility")
        if not isinstance(compatibility, dict) or not compatibility:
            errors.append(f"{prefix}: compatibility matrix is required")
        security = skill.get("security_review")
        if not isinstance(security, dict) or not isinstance(security.get("reviewed"), bool) or security.get("result") not in {"approved", "review_required", "blocked"}:
            errors.append(f"{prefix}: invalid security_review")
        execution = skill.get("execution")
        if not isinstance(execution, dict):
            errors.append(f"{prefix}: execution contract is required")
            execution = {}
        if not _safe_relative_path(execution.get("entrypoint")):
            errors.append(f"{prefix}: entrypoint must be a safe repository-relative path")
        if execution.get("network") is not False:
            errors.append(f"{prefix}: network must remain disabled by default")
        if execution.get("secret_access") is not False:
            errors.append(f"{prefix}: secret_access must be false")
        write_scope = execution.get("write_scope")
        if not isinstance(write_scope, list) or any(not _safe_relative_path(p) for p in write_scope):
            errors.append(f"{prefix}: write_scope must contain safe relative paths")
        status = skill.get("status")
        if status not in ALLOWED_STATUS:
            errors.append(f"{prefix}: unsupported status")
        if status == "AVAILABLE":
            gates = (
                bool(skill.get("license_spdx")) and SHA_RE.fullmatch(str(skill.get("source_commit", ""))),
                isinstance(compatibility, dict) and bool(compatibility),
                isinstance(security, dict) and security.get("reviewed") is True and security.get("result") == "approved",
                isinstance(skill.get("tests"), list) and bool(skill["tests"]),
                execution.get("network") is False and execution.get("secret_access") is False,
                isinstance(skill.get("evidence_urls"), list) and bool(skill["evidence_urls"]),
            )
            if not all(gates):
                errors.append(f"{prefix}: AVAILABLE is forbidden until every provenance, compatibility, security, test and execution gate passes")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("registry", nargs="?", default="factory/skills/registry.json")
    args = parser.parse_args()
    try:
        data = json.loads(Path(args.registry).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: cannot read registry: {exc}", file=sys.stderr)
        return 2
    errors = validate_registry(data)
    if errors:
        for error in errors:
            print(f"ERROR: {error}")
        return 1
    print(f"OK: registry valid ({len(data['skills'])} skill(s)); execution is not performed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
