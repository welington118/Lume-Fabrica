"""Negative tests for the declarative sandbox contract."""
from __future__ import annotations

import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from sandbox_contract import validate_contract

CONTRACT_PATH = ROOT / "knowledge" / "sandbox-contract.json"


class SandboxContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))

    def test_committed_contract_is_valid_and_disabled(self):
        self.assertEqual(validate_contract(self.contract), [])
        self.assertFalse(self.contract["execution_enabled"])
        self.assertEqual(self.contract["runtime_status"], "blocked")

    def test_network_must_be_disabled(self):
        changed = copy.deepcopy(self.contract)
        changed["required_isolation"]["network"] = True
        self.assertIn("network must be false", validate_contract(changed))

    def test_secrets_are_forbidden(self):
        changed = copy.deepcopy(self.contract)
        changed["required_isolation"]["secrets"] = True
        self.assertIn("secrets must be false", validate_contract(changed))

    def test_host_mounts_and_docker_socket_are_forbidden(self):
        for key in ("host_mounts", "docker_socket"):
            changed = copy.deepcopy(self.contract)
            changed["required_isolation"][key] = True
            self.assertIn(f"{key} must be false", validate_contract(changed))

    def test_privileged_and_root_execution_are_forbidden(self):
        for key in ("privileged", "run_as_root"):
            changed = copy.deepcopy(self.contract)
            changed["required_isolation"][key] = True
            self.assertIn(f"{key} must be false", validate_contract(changed))

    def test_execution_cannot_be_enabled_by_configuration(self):
        changed = copy.deepcopy(self.contract)
        changed["execution_enabled"] = True
        self.assertIn("execution_enabled must be false", validate_contract(changed))

    def test_resource_limits_are_bounded(self):
        changed = copy.deepcopy(self.contract)
        changed["resource_limits"]["memory_mb_max"] = 8192
        self.assertIn("memory_mb_max must be an integer in [128, 2048]", validate_contract(changed))

    def test_incomplete_promotion_evidence_is_rejected(self):
        changed = copy.deepcopy(self.contract)
        changed["promotion_gates"].remove("network_denial_test_passed")
        self.assertTrue(any("promotion_gates" in error for error in validate_contract(changed)))

    def test_symlink_escape_protection_is_required(self):
        changed = copy.deepcopy(self.contract)
        changed["filesystem"]["reject_symlink_escape"] = False
        self.assertIn("reject_symlink_escape must be true", validate_contract(changed))

    def test_nested_non_string_gate_is_rejected_without_exception(self):
        changed = copy.deepcopy(self.contract)
        changed["promotion_gates"].append(["unexpected", "nested"])
        self.assertTrue(any("promotion_gates" in error for error in validate_contract(changed)))

    def test_boolean_schema_version_is_rejected(self):
        changed = copy.deepcopy(self.contract)
        changed["schema_version"] = True
        self.assertIn("schema_version must be integer 1", validate_contract(changed))

    def test_empty_or_non_string_limitations_are_rejected(self):
        for value in ([""], [None], "not-an-array"):
            changed = copy.deepcopy(self.contract)
            changed["limitations"] = value
            self.assertIn("limitations must be a string array with non-empty entries", validate_contract(changed))

    def test_unknown_top_level_key_is_rejected(self):
        changed = copy.deepcopy(self.contract)
        changed["execution_override"] = True
        self.assertTrue(any("contract has unexpected keys" in error for error in validate_contract(changed)))

    def test_unknown_nested_key_is_rejected(self):
        changed = copy.deepcopy(self.contract)
        changed["required_isolation"]["allow_network_if_needed"] = False
        self.assertTrue(any("required_isolation has unexpected keys" in error for error in validate_contract(changed)))

    def test_every_evidence_flag_must_be_true(self):
        for key in self.contract["evidence"]:
            changed = copy.deepcopy(self.contract)
            changed["evidence"][key] = False
            self.assertIn(f"evidence.{key} must be true", validate_contract(changed))

    def test_missing_evidence_flag_is_rejected(self):
        changed = copy.deepcopy(self.contract)
        del changed["evidence"]["record_output_sha256"]
        self.assertTrue(any("evidence is missing keys" in error for error in validate_contract(changed)))

    def test_duplicate_promotion_gate_is_rejected(self):
        changed = copy.deepcopy(self.contract)
        changed["promotion_gates"].append(changed["promotion_gates"][0])
        self.assertTrue(any("promotion_gates" in error for error in validate_contract(changed)))


if __name__ == "__main__":
    unittest.main()
