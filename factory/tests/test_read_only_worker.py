"""Negative and positive contract tests for the allowlisted read-only worker."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from read_only_worker import parse_request, run_request


class ReadOnlyWorkerTests(unittest.TestCase):
    def test_duplicate_json_keys_rejected(self):
        with self.assertRaises(ValueError):
            parse_request('{"operation":"catalog_audit","operation":"job_classify"}')

    def test_nested_duplicate_json_keys_rejected(self):
        with self.assertRaises(ValueError):
            parse_request('{"operation":"job_classify","payload":{"status":"success","status":"failure"}}')

    def test_oversized_request_rejected(self):
        with self.assertRaises(ValueError):
            parse_request(" " * (1_048_577))

    def test_non_object_rejected(self):
        result = run_request([])
        self.assertEqual(result["status"], "rejected")
        self.assertFalse(result["execution_allowed"])

    def test_unknown_operation_rejected(self):
        self.assertEqual(run_request({"operation": "shell"})["status"], "rejected")

    def test_extra_fields_rejected(self):
        self.assertEqual(run_request({"operation": "catalog_audit", "command": "id"})["status"], "rejected")

    def test_file_audit_rejects_payload(self):
        self.assertEqual(run_request({"operation": "catalog_audit", "payload": {"path": "/tmp/x"}})["status"], "rejected")

    def test_job_classify_requires_object(self):
        self.assertEqual(run_request({"operation": "job_classify"})["status"], "rejected")

    def test_empty_job_is_not_a_pass(self):
        result = run_request({"operation": "job_classify", "payload": {"status": "completed", "conclusion": "success", "steps": []}})
        self.assertEqual(result["status"], "completed")
        self.assertFalse(result["details"]["execution_verified"])
        self.assertFalse(result["execution_started"])

    def test_job_with_failed_step_is_not_a_pass(self):
        result = run_request({"operation": "job_classify", "payload": {
            "status": "completed", "conclusion": "failure",
            "steps": [{"name": "test", "conclusion": "failure"}],
        }})
        self.assertEqual(result["details"]["classification"]["classification"], "STEP_FAILURE")

    def test_catalog_audit_is_read_only(self):
        result = run_request({"operation": "catalog_audit"})
        self.assertIn(result["status"], {"completed", "validation_failed", "error"})
        self.assertFalse(result["write_performed"])
        self.assertFalse(result["network_used"])
        self.assertFalse(result["subprocess_used"])

    def test_profile_audit_never_attests_runtime(self):
        result = run_request({"operation": "profile_audit"})
        self.assertIn(result["status"], {"completed", "validation_failed", "error"})
        self.assertFalse(result["execution_allowed"])
        if result["status"] == "completed":
            self.assertTrue(result["details"]["all_profiles_not_connected"])


if __name__ == "__main__":
    unittest.main()
