"""Fail-closed validation primitives for the future Lume agent runtime.

This module validates task and patch boundaries only. It does not call a model,
execute a sandbox, access GitHub, or apply patches.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable
from urllib.parse import urlparse

REPOSITORY = "welington118/Lume2-Launcher"
SHA_RE = re.compile(r"^[a-fA-F0-9]{40}$")
TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,79}$")
PROTECTED_BRANCHES = {"main", "master", "play", "production", "release"}
ALLOWED_PROFILES = {"factory-python", "android-debug"}
TASK_KEYS = {"schema_version", "task_id", "repository", "issue_url", "base_ref", "base_commit", "work_branch", "allowed_paths", "validation_profile", "sandbox"}
SANDBOX_KEYS = {"network", "secrets", "production_credentials", "writable_paths", "timeout_seconds"}
BRANCH_RE = re.compile(r"^(?!.*(?:^|/)[^/]*\.lock(?:/|$))dev/[A-Za-z0-9_-]+(?:[.-][A-Za-z0-9_-]+)*(?:/[A-Za-z0-9_-]+(?:[.-][A-Za-z0-9_-]+)*)*$")
SAFE_REPO_PATH_RE = re.compile(r"^[A-Za-z0-9_-](?:[A-Za-z0-9._-]*[A-Za-z0-9_-])?(?:/[A-Za-z0-9_-](?:[A-Za-z0-9._-]*[A-Za-z0-9_-])?)*(?![\s\S])")


@dataclass(frozen=True)
class ValidationIssue:
    code: str
    message: str


def safe_repo_path(value: object) -> bool:
    return isinstance(value, str) and bool(SAFE_REPO_PATH_RE.fullmatch(value))


def _dev_branch(value: object) -> bool:
    if not isinstance(value, str) or not value.startswith("dev/"):
        return False
    suffix = value[4:]
    return bool(BRANCH_RE.fullmatch(value)) and all(part not in {"", ".", ".."} for part in suffix.split("/"))


def validate_task(task: object) -> list[ValidationIssue]:
    issues: list[ValidationIssue] = []
    if not isinstance(task, dict):
        return [ValidationIssue("TASK_TYPE", "task must be an object")]
    required = TASK_KEYS
    for key in required:
        if key not in task:
            issues.append(ValidationIssue("MISSING_FIELD", f"missing required field: {key}"))
    if type(task.get("schema_version")) is not int or task.get("schema_version") != 1:
        issues.append(ValidationIssue("SCHEMA_VERSION", "schema_version must be 1"))
    if set(task) - TASK_KEYS:
        issues.append(ValidationIssue("UNKNOWN_FIELD", "task contains unexpected fields"))
    if task.get("repository") != REPOSITORY:
        issues.append(ValidationIssue("REPOSITORY_SCOPE", "task repository is outside the authorized Lume repository"))
    task_id = task.get("task_id")
    if not isinstance(task_id, str) or not TASK_ID_RE.fullmatch(task_id):
        issues.append(ValidationIssue("TASK_ID", "invalid task_id"))
    issue_url = task.get("issue_url")
    parsed = urlparse(issue_url) if isinstance(issue_url, str) else None
    if not parsed or parsed.scheme != "https" or parsed.netloc != "github.com" or not re.fullmatch(r"/welington118/Lume2-Launcher/issues/[1-9][0-9]*", parsed.path):
        issues.append(ValidationIssue("ISSUE_SCOPE", "issue_url must reference an issue in the authorized repository"))
    if not _dev_branch(task.get("base_ref")) or task.get("base_ref") in PROTECTED_BRANCHES:
        issues.append(ValidationIssue("BASE_BRANCH", "base_ref must be an isolated DEV branch"))
    if not _dev_branch(task.get("work_branch")) or task.get("work_branch") in PROTECTED_BRANCHES:
        issues.append(ValidationIssue("WORK_BRANCH", "work_branch must be an isolated DEV branch"))
    if task.get("base_ref") == task.get("work_branch"):
        issues.append(ValidationIssue("BRANCH_COLLISION", "work_branch must differ from base_ref"))
    if not SHA_RE.fullmatch(str(task.get("base_commit", ""))):
        issues.append(ValidationIssue("BASE_COMMIT", "base_commit must be a full immutable commit SHA"))
    paths = task.get("allowed_paths")
    if not isinstance(paths, list) or not paths:
        issues.append(ValidationIssue("PATH_SCOPE", "allowed_paths must be a non-empty array"))
    elif any(not safe_repo_path(path) for path in paths):
        issues.append(ValidationIssue("UNSAFE_PATH", "allowed_paths contains an unsafe path"))
    elif len(paths) != len(set(paths)):
        issues.append(ValidationIssue("DUPLICATE_PATH", "allowed_paths must not contain duplicates"))
    if task.get("validation_profile") not in ALLOWED_PROFILES:
        issues.append(ValidationIssue("VALIDATION_PROFILE", "unknown validation profile"))
    sandbox = task.get("sandbox")
    if not isinstance(sandbox, dict):
        issues.append(ValidationIssue("SANDBOX", "sandbox contract is required"))
    else:
        if set(sandbox) != SANDBOX_KEYS:
            issues.append(ValidationIssue("SANDBOX_FIELDS", "sandbox has missing or unexpected fields"))
        if sandbox.get("network") is not False:
            issues.append(ValidationIssue("NETWORK", "network access must be disabled"))
        if sandbox.get("secrets") is not False or sandbox.get("production_credentials") is not False:
            issues.append(ValidationIssue("CREDENTIALS", "secrets and production credentials are forbidden"))
        writable = sandbox.get("writable_paths")
        if not isinstance(writable, list) or not writable or any(not safe_repo_path(p) for p in writable):
            issues.append(ValidationIssue("WRITABLE_PATHS", "writable_paths must be safe and non-empty"))
        elif len(writable) != len(set(writable)):
            issues.append(ValidationIssue("DUPLICATE_WRITABLE_PATH", "writable_paths must not contain duplicates"))
        elif isinstance(paths, list) and all(safe_repo_path(p) for p in paths) and not set(writable).issubset(set(paths)):
            issues.append(ValidationIssue("WRITE_ESCALATION", "sandbox writable paths exceed allowed_paths"))
        timeout = sandbox.get("timeout_seconds")
        if not isinstance(timeout, int) or isinstance(timeout, bool) or not 30 <= timeout <= 3600:
            issues.append(ValidationIssue("TIMEOUT", "timeout_seconds must be between 30 and 3600"))
    return issues


def validate_patch_paths(changed_paths: Iterable[str], allowed_paths: Iterable[str]) -> list[ValidationIssue]:
    issues = []
    allowed_list = list(allowed_paths)
    if not allowed_list or any(not safe_repo_path(root) for root in allowed_list):
        return [ValidationIssue("INVALID_ALLOWED_PATHS", "patch allowlist must contain only safe repository-relative paths")]
    if len(allowed_list) != len(set(allowed_list)):
        return [ValidationIssue("DUPLICATE_ALLOWED_PATHS", "patch allowlist must not contain duplicates")]
    allowed = set(allowed_list)
    for path in changed_paths:
        segments = path.split("/") if isinstance(path, str) else []
        if (not isinstance(path, str) or not path or "\\" in path or path.startswith("/")
                or any(segment in {"", ".", ".."} for segment in segments)):
            issues.append(ValidationIssue("UNSAFE_PATCH_PATH", f"unsafe changed path: {path!r}"))
        elif not any(path == root or path.startswith(root.rstrip("/") + "/") for root in allowed):
            issues.append(ValidationIssue("PATCH_OUT_OF_SCOPE", f"changed path is outside task scope: {path}"))
        elif not safe_repo_path(path):
            issues.append(ValidationIssue("UNSAFE_PATCH_PATH", f"unsafe changed path: {path!r}"))
    return issues
