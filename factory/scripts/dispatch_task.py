"""Deterministic, declarative task-to-agent-profile dispatcher.

This module selects a documented role profile only. It does not invoke models,
execute tools, create sandboxes, access GitHub, or apply patches.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PROJECTS_DIR = ROOT / "projects"
PROFILE_FILE = ROOT / "knowledge" / "agent-profiles.json"
CATALOG_FILE = ROOT / "knowledge" / "skill-catalog.json"
REPOSITORY_PATTERN = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")

TASK_ROUTES = {
    "research": "researcher",
    "architecture": "architect",
    "android_change": "android_developer",
    "ci_diagnosis": "ci_engineer",
    "qa_validation": "qa_engineer",
    "security_review": "security_reviewer",
    "github_delivery": "github_integrator",
}
TASK_KEYS = {"task_id", "task_type", "goal", "repository"}


def registered_repositories() -> set[str]:
    """Return repositories explicitly registered by factory project manifests.

    Invalid or incomplete manifests are ignored, which fails closed: a project
    cannot be dispatched until its repository is explicitly registered.
    """
    repositories: set[str] = set()
    for path in sorted(PROJECTS_DIR.glob("*.json")):
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            continue
        repository = document.get("repository") if isinstance(document, dict) else None
        if isinstance(repository, str) and REPOSITORY_PATTERN.fullmatch(repository):
            repositories.add(repository)
    return repositories


def dispatch_task(
    task: Any,
    profiles_doc: Any,
    catalog_doc: Any,
    allowed_repositories: set[str] | None = None,
) -> dict[str, Any]:
    if not isinstance(task, dict):
        return {"status": "rejected", "reason": "task must be a JSON object"}
    if set(task) != TASK_KEYS:
        return {"status": "rejected", "reason": "task must contain exactly: " + ", ".join(sorted(TASK_KEYS))}
    for key in ("task_id", "task_type", "goal", "repository"):
        if not isinstance(task.get(key), str) or not task[key].strip():
            return {"status": "rejected", "reason": f"{key} must be a non-empty string"}

    repository_allowlist = registered_repositories() if allowed_repositories is None else allowed_repositories
    if task["repository"] not in repository_allowlist:
        return {"status": "rejected", "reason": "repository is not registered in factory/projects"}

    profile_id = TASK_ROUTES.get(task["task_type"])
    if profile_id is None:
        return {"status": "rejected", "reason": "unsupported task_type"}

    profiles = profiles_doc.get("profiles") if isinstance(profiles_doc, dict) else None
    if not isinstance(profiles, list):
        return {"status": "rejected", "reason": "agent profiles document is invalid"}
    matches = [p for p in profiles if isinstance(p, dict) and p.get("id") == profile_id]
    if len(matches) != 1:
        return {"status": "rejected", "reason": "required profile is missing or duplicated"}
    profile = matches[0]

    skills = catalog_doc.get("skills") if isinstance(catalog_doc, dict) else None
    if not isinstance(skills, list):
        return {"status": "rejected", "reason": "skill catalog is invalid"}
    skill_map = {
        item.get("id"): item for item in skills
        if isinstance(item, dict) and isinstance(item.get("id"), str)
    }
    required = profile.get("required_skills")
    if not isinstance(required, list) or not required or any(not isinstance(x, str) for x in required):
        return {"status": "rejected", "reason": "profile required_skills is invalid"}
    missing = sorted(set(required) - set(skill_map))
    if missing:
        return {"status": "rejected", "reason": "profile references missing skills", "missing_skills": missing}

    runtime_status = profile.get("runtime_status")
    if runtime_status != "available":
        state = "plan_only_not_executable"
    else:
        # A declarative profile cannot grant execution authority by itself.
        state = "runtime_attestation_required"

    return {
        "status": state,
        "task_id": task["task_id"],
        "task_type": task["task_type"],
        "repository": task["repository"],
        "profile_id": profile_id,
        "profile_title": profile.get("title"),
        "runtime_status": runtime_status,
        "required_skills": [
            {"id": skill_id, "status": skill_map[skill_id].get("status")}
            for skill_id in required
        ],
        "allowed_actions": profile.get("allowed_actions", []),
        "forbidden_actions": profile.get("forbidden_actions", []),
        "evidence_required": profile.get("evidence_required", []),
        "execution_started": False,
    }


def main() -> int:
    try:
        task = json.load(sys.stdin)
        profiles = json.loads(PROFILE_FILE.read_text(encoding="utf-8"))
        catalog = json.loads(CATALOG_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(json.dumps({"status": "rejected", "reason": f"input or registry load failed: {exc}"}))
        return 2
    result = dispatch_task(task, profiles, catalog)
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return 0 if result.get("status") in {"plan_only_not_executable", "runtime_attestation_required"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
