"""Static fail-closed validation for the declarative sandbox contract.

This module validates policy data only. It does not create or attest a sandbox.
"""
from __future__ import annotations

from typing import Any

REQUIRED_FALSE = (
    "network", "secrets", "production_credentials", "host_mounts",
    "docker_socket", "privileged", "run_as_root",
)
REQUIRED_TRUE = (
    "read_only_root_filesystem", "ephemeral_workspace",
    "process_group_kill_on_timeout", "seccomp_or_stronger",
    "apparmor_or_equivalent",
)
REQUIRED_GATES = {
    "runtime_binary_and_version_pinned",
    "image_or_environment_digest_pinned",
    "license_and_transitive_dependencies_reviewed",
    "network_denial_test_passed",
    "secret_absence_test_passed",
    "host_mount_and_socket_absence_test_passed",
    "privilege_and_root_restriction_test_passed",
    "cpu_memory_pid_and_timeout_limits_tested",
    "filesystem_escape_tests_passed",
    "workspace_cleanup_test_passed",
    "independent_security_review_passed",
    "reproducible_smoke_test_passed",
}
REQUIRED_EVIDENCE = {
    "record_runtime_and_image_digest",
    "record_policy_digest",
    "record_task_and_base_commit",
    "record_changed_path_list",
    "record_test_exit_codes",
    "record_output_sha256",
    "reject_missing_or_incomplete_evidence",
}
TOP_LEVEL_KEYS = {
    "schema_version", "capability", "runtime_status", "execution_enabled",
    "contract_only", "required_isolation", "resource_limits", "filesystem",
    "execution", "evidence", "promotion_gates", "limitations",
}
ISOLATION_KEYS = set(REQUIRED_FALSE) | set(REQUIRED_TRUE)
RESOURCE_LIMITS = {
    "cpu_count_max": (1, 2),
    "memory_mb_max": (128, 2048),
    "pids_max": (1, 128),
    "timeout_seconds_max": (1, 900),
    "workspace_mb_max": (1, 1024),
}
FILESYSTEM_KEYS = {
    "writable_paths_source", "reject_symlink_escape", "reject_absolute_paths",
    "reject_parent_traversal", "discard_workspace_after_run",
}
EXECUTION_KEYS = {
    "allowlisted_profiles_only", "untrusted_inputs_are_data",
    "shell_interpolation_of_untrusted_values", "network_egress_default",
    "inherit_environment", "inherit_host_credentials",
}


def _check_exact_keys(value: dict[str, Any], expected: set[str],
                      label: str, errors: list[str]) -> None:
    missing = expected - value.keys()
    unexpected = value.keys() - expected
    if missing:
        errors.append(f"{label} is missing keys: {', '.join(sorted(missing))}")
    if unexpected:
        errors.append(f"{label} has unexpected keys: {', '.join(sorted(unexpected))}")


def validate_contract(document: Any) -> list[str]:
    """Return validation errors without raising for malformed JSON-shaped data."""
    errors: list[str] = []
    if not isinstance(document, dict):
        return ["contract must be an object"]
    _check_exact_keys(document, TOP_LEVEL_KEYS, "contract", errors)

    if type(document.get("schema_version")) is not int or document.get("schema_version") != 1:
        errors.append("schema_version must be integer 1")
    if document.get("capability") != "factory.sandbox_execution":
        errors.append("unexpected capability")
    if document.get("runtime_status") != "blocked":
        errors.append("runtime_status must remain blocked until evidence exists")
    if document.get("execution_enabled") is not False:
        errors.append("execution_enabled must be false")
    if document.get("contract_only") is not True:
        errors.append("contract_only must be true")

    isolation = document.get("required_isolation")
    if not isinstance(isolation, dict):
        errors.append("required_isolation must be an object")
    else:
        _check_exact_keys(isolation, ISOLATION_KEYS, "required_isolation", errors)
        for key in REQUIRED_FALSE:
            if isolation.get(key) is not False:
                errors.append(f"{key} must be false")
        for key in REQUIRED_TRUE:
            if isolation.get(key) is not True:
                errors.append(f"{key} must be true")

    limits = document.get("resource_limits")
    if not isinstance(limits, dict):
        errors.append("resource_limits must be an object")
    else:
        _check_exact_keys(limits, set(RESOURCE_LIMITS), "resource_limits", errors)
        for key, (minimum, maximum) in RESOURCE_LIMITS.items():
            value = limits.get(key)
            if type(value) is not int or not minimum <= value <= maximum:
                errors.append(f"{key} must be an integer in [{minimum}, {maximum}]")

    filesystem = document.get("filesystem")
    if not isinstance(filesystem, dict):
        errors.append("filesystem must be an object")
    else:
        _check_exact_keys(filesystem, FILESYSTEM_KEYS, "filesystem", errors)
        for key in ("reject_symlink_escape", "reject_absolute_paths",
                    "reject_parent_traversal", "discard_workspace_after_run"):
            if filesystem.get(key) is not True:
                errors.append(f"{key} must be true")
        if filesystem.get("writable_paths_source") != "task_allowlist_intersection":
            errors.append("writable_paths_source must be task_allowlist_intersection")

    execution = document.get("execution")
    if not isinstance(execution, dict):
        errors.append("execution must be an object")
    else:
        _check_exact_keys(execution, EXECUTION_KEYS, "execution", errors)
        for key in ("allowlisted_profiles_only", "untrusted_inputs_are_data"):
            if execution.get(key) is not True:
                errors.append(f"{key} must be true")
        for key in ("shell_interpolation_of_untrusted_values",
                    "inherit_environment", "inherit_host_credentials"):
            if execution.get(key) is not False:
                errors.append(f"{key} must be false")
        if execution.get("network_egress_default") != "deny":
            errors.append("network_egress_default must be deny")

    evidence = document.get("evidence")
    if not isinstance(evidence, dict):
        errors.append("evidence must be an object")
    else:
        _check_exact_keys(evidence, REQUIRED_EVIDENCE, "evidence", errors)
        for key in REQUIRED_EVIDENCE:
            if evidence.get(key) is not True:
                errors.append(f"evidence.{key} must be true")

    gates = document.get("promotion_gates")
    if not isinstance(gates, list) or any(not isinstance(gate, str) for gate in gates):
        errors.append("promotion_gates must be a unique string array including every required evidence gate")
    elif len(gates) != len(set(gates)) or not REQUIRED_GATES.issubset(set(gates)):
        errors.append("promotion_gates must be a unique string array including every required evidence gate")

    limitations = document.get("limitations")
    if (
        not isinstance(limitations, list)
        or any(not isinstance(item, str) or not item.strip() for item in limitations)
    ):
        errors.append("limitations must be a string array with non-empty entries")
    return errors
