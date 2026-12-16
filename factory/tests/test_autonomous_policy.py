import unittest
from factory.scripts.validate_autonomous_policy import validate

def good():
    import json
    return json.loads('''{
  "schema_version": 1,
  "mode": "AUTONOMOUS_WITH_BOUNDED_REPAIR_AND_INDEPENDENT_VERIFICATION",
  "preservation": {
    "protected_branches": [
      "main",
      "PLAY",
      "releases/*"
    ],
    "changes_only_in": [
      "factory/*",
      "isolated-workspaces/*"
    ],
    "never_rewrite_project_structure": true,
    "require_smallest_safe_patch": true,
    "require_pre_change_snapshot": true,
    "require_rollback_point": true,
    "require_diff_review": true
  },
  "repair_loop": {
    "enabled": true,
    "max_attempts_per_failure": 2,
    "retry_infrastructure_failures": false,
    "retry_only_after_failure_classification": true,
    "require_failure_evidence": true,
    "require_targeted_tests": true,
    "require_full_regression_after_patch": true,
    "require_independent_verifier": true,
    "stop_on_new_failure": true,
    "stop_on_scope_expansion": true,
    "preserve_all_failed_reports": true,
    "outcome_without_runner": "BLOCKED_NO_RUNNER",
    "outcome_without_sdk_or_device": "BLOCKED_MISSING_CAPABILITY",
    "outcome_without_license_evidence": "BLOCKED_LICENSE_REVIEW"
  },
  "autonomous_actions": {
    "research_public_sources": true,
    "inspect_licenses": true,
    "update_discovery_catalog": true,
    "generate_code_in_isolated_branch": true,
    "run_static_checks": true,
    "run_unit_tests": true,
    "run_builds_on_matching_runners": true,
    "run_emulator_and_device_tests_when_available": true,
    "apply_low_risk_local_repairs": true,
    "open_draft_pull_requests": true,
    "merge": false,
    "release": false,
    "publish": false,
    "production_signing": false,
    "modify_secrets_or_credentials": false,
    "modify_protected_branches": false,
    "change_permissions_or_privacy_sensitive_apis": false,
    "install_or_execute_unreviewed_remote_scripts": false
  },
  "quality_gates": {
    "required": [
      "format",
      "lint",
      "static_analysis",
      "unit_tests",
      "integration_tests_when_available",
      "build_per_target",
      "runtime_test_per_target_when_required",
      "security_scan",
      "dependency_scan",
      "license_scan",
      "sbom",
      "independent_review"
    ],
    "missing_evidence": "BLOCKED_NOT_PASSED",
    "build_does_not_imply_runtime": true,
    "test_report_required_for_pass": true,
    "independent_review_required": true
  },
  "licensing": {
    "require_spdx_identifier": true,
    "require_license_text_or_canonical_reference": true,
    "require_source_repository": true,
    "require_exact_commit_or_release_pin": true,
    "require_dependency_and_asset_inventory": true,
    "unknown_or_missing_license": "BLOCK",
    "copyleft_license": "REVIEW_COMPATIBILITY",
    "noncommercial_or_field_of_use_restrictions": "BLOCK",
    "prefer_permissive_for_reusable_tooling": [
      "MIT",
      "Apache-2.0",
      "BSD-2-Clause",
      "BSD-3-Clause",
      "ISC",
      "0BSD",
      "Zlib"
    ],
    "preserve_license_text_and_notices": true,
    "preserve_source_archive_and_checksums": true,
    "pin_versions_and_hashes": true,
    "preserve_version_scoped_grants": true,
    "preserve_exact_license_and_notices": true,
    "require_license_recheck_on_upgrade": true,
    "never_claim_future_versions_keep_same_license": true
  },
  "platform_targets": [
    "android",
    "ios",
    "ipados",
    "windows",
    "macos",
    "linux",
    "chromeos",
    "wear-os",
    "watchos",
    "garmin-connect-iq",
    "fitbit",
    "zepp-os",
    "huawei-wearables",
    "android-tv",
    "google-tv",
    "fire-tv",
    "fire-tv-vega",
    "tvos",
    "samsung-tizen",
    "lg-webos",
    "roku-os",
    "vidaa",
    "titan-os",
    "whale-os"
  ],
  "community_sources": [
    "github",
    "fdroid",
    "gitlab",
    "codeberg",
    "sourcehut",
    "debian",
    "archlinux",
    "fedora",
    "opensource.org",
    "spdx.org",
    "official-vendor-documentation",
    "maintainer-forums",
    "official-project-forums",
    "public-issue-trackers"
  ],
  "evidence_retention": {
    "preserve_success_and_failure_reports": true,
    "sha256_every_artifact": true,
    "immutable_archive_required_for_permanent_retention": true,
    "github_artifact_retention_is_not_permanent": true
  }
}
''')

class AutonomousPolicyTests(unittest.TestCase):
    def test_policy_valid(self):
        self.assertEqual(validate(good()),[])
    def test_rejects_auto_merge(self):
        p=good(); p["autonomous_actions"]["merge"]=True
        self.assertTrue(any("merge" in e for e in validate(p)))
    def test_rejects_unbounded_retries(self):
        p=good(); p["repair_loop"]["max_attempts_per_failure"]=99
        self.assertTrue(any("attempts" in e for e in validate(p)))
    def test_rejects_missing_license_block(self):
        p=good(); p["licensing"]["unknown_or_missing_license"]="ALLOW"
        self.assertTrue(any("unknown licenses" in e for e in validate(p)))
    def test_rejects_missing_evidence_pass(self):
        p=good(); p["quality_gates"]["missing_evidence"]="PASSED"
        self.assertTrue(any("missing evidence" in e for e in validate(p)))
    def test_rejects_missing_version_scoped_license_rights(self):
        p=good(); p["licensing"]["preserve_version_scoped_grants"]=False
        self.assertTrue(any("preserve_version_scoped_grants" in e for e in validate(p)))
    def test_rejects_upgrade_without_license_recheck(self):
        p=good(); p["licensing"]["require_license_recheck_on_upgrade"]=False
        self.assertTrue(any("require_license_recheck_on_upgrade" in e for e in validate(p)))
    def test_rejects_structure_rewrite(self):
        p=good(); p["preservation"]["never_rewrite_project_structure"]=False
        self.assertTrue(any("never_rewrite_project_structure" in e for e in validate(p)))

if __name__=="__main__":
    unittest.main()
