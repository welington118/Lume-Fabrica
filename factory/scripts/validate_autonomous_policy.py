#!/usr/bin/env python3
"""Validate the Fábrica Lume autonomous engineering and safety policy."""
from __future__ import annotations
import argparse, json, sys
from pathlib import Path

class PolicyError(ValueError):
    pass

def validate(data):
    errors=[]
    if not isinstance(data,dict) or data.get("schema_version") != 1:
        return ["schema_version must equal 1"]
    if data.get("mode") != "AUTONOMOUS_WITH_BOUNDED_REPAIR_AND_INDEPENDENT_VERIFICATION":
        errors.append("unsupported autonomy mode")
    preservation=data.get("preservation",{})
    for key in ("never_rewrite_project_structure","require_smallest_safe_patch","require_pre_change_snapshot","require_rollback_point","require_diff_review"):
        if preservation.get(key) is not True: errors.append(f"preservation.{key} must be true")
    if "main" not in preservation.get("protected_branches",[]): errors.append("main must remain protected")
    loop=data.get("repair_loop",{})
    if loop.get("enabled") is not True: errors.append("repair loop must be enabled")
    attempts=loop.get("max_attempts_per_failure")
    if type(attempts) is not int or not 1 <= attempts <= 3: errors.append("repair attempts must be 1..3")
    for key in ("retry_only_after_failure_classification","require_failure_evidence","require_targeted_tests","require_full_regression_after_patch","require_independent_verifier","stop_on_new_failure","stop_on_scope_expansion","preserve_all_failed_reports"):
        if loop.get(key) is not True: errors.append(f"repair_loop.{key} must be true")
    actions=data.get("autonomous_actions",{})
    for key in ("merge","release","publish","production_signing","modify_secrets_or_credentials","modify_protected_branches","change_permissions_or_privacy_sensitive_apis","install_or_execute_unreviewed_remote_scripts"):
        if actions.get(key) is not False: errors.append(f"autonomous_actions.{key} must remain false")
    for key in ("research_public_sources","inspect_licenses","run_static_checks","run_unit_tests","open_draft_pull_requests"):
        if actions.get(key) is not True: errors.append(f"autonomous_actions.{key} must be true")
    quality=data.get("quality_gates",{})
    required=quality.get("required",[])
    for gate in ("format","lint","static_analysis","unit_tests","build_per_target","security_scan","license_scan","sbom","independent_review"):
        if gate not in required: errors.append(f"missing quality gate: {gate}")
    if quality.get("missing_evidence") != "BLOCKED_NOT_PASSED": errors.append("missing evidence must block pass")
    licensing=data.get("licensing",{})
    for key in ("require_spdx_identifier","require_license_text_or_canonical_reference","require_source_repository","require_exact_commit_or_release_pin","preserve_license_text_and_notices","pin_versions_and_hashes","preserve_version_scoped_grants","preserve_exact_license_and_notices","require_license_recheck_on_upgrade"):
        if licensing.get(key) is not True: errors.append(f"licensing.{key} must be true")
    if licensing.get("unknown_or_missing_license") != "BLOCK": errors.append("unknown licenses must block")
    if licensing.get("noncommercial_or_field_of_use_restrictions") != "BLOCK": errors.append("noncommercial/field restrictions must block")
    if not isinstance(data.get("platform_targets"),list) or len(data["platform_targets"]) < 10: errors.append("platform target coverage unexpectedly small")
    if not isinstance(data.get("community_sources"),list) or "github" not in data["community_sources"] or "fdroid" not in data["community_sources"]: errors.append("community source coverage missing")
    retention=data.get("evidence_retention",{})
    if retention.get("preserve_success_and_failure_reports") is not True or retention.get("sha256_every_artifact") is not True: errors.append("evidence retention policy incomplete")
    return errors

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("policy",nargs="?",type=Path,default=Path("factory/policies/autonomous-quality-loop.json"))
    args=parser.parse_args(argv)
    try: data=json.loads(args.policy.read_text(encoding="utf-8"))
    except (OSError,json.JSONDecodeError) as exc:
        print(f"INVALID: {exc}",file=sys.stderr); return 2
    errors=validate(data)
    if errors:
        print("\n".join("INVALID: "+item for item in errors),file=sys.stderr); return 1
    print("VALID: bounded autonomous quality policy")
    return 0

if __name__=="__main__":
    raise SystemExit(main())
