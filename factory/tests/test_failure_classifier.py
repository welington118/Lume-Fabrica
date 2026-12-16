import unittest
from factory.scripts.classify_test_failure import classify

def evidence(**updates):
    data = {"schema_version":1,"run_id":123,"job_id":456,"conclusion":"failure",
            "steps":None,"logs_available":False,"log_excerpt":"","target":{"platform":"android"}}
    data.update(updates)
    return data

class FailureClassifierTests(unittest.TestCase):
    def test_missing_steps_and_logs_are_insufficient_not_source_bug(self):
        result = classify(evidence())
        self.assertEqual(result["classification"], "INSUFFICIENT_EVIDENCE")
        self.assertFalse(result["repair_plan_allowed"])

    def test_sdk_missing_is_capability_blocker(self):
        result = classify(evidence(steps=[], logs_available=True, log_excerpt="Android SDK location not found"))
        self.assertEqual(result["classification"], "MISSING_CAPABILITY")
        self.assertFalse(result["repair_plan_allowed"])

    def test_license_problem_blocks_adoption(self):
        result = classify(evidence(steps=[], logs_available=True, log_excerpt="license missing: no SPDX identifier"))
        self.assertEqual(result["classification"], "LICENSE_BLOCKER")
        self.assertFalse(result["repair_plan_allowed"])

    def test_infrastructure_failure_does_not_trigger_source_repair(self):
        result = classify(evidence(steps=[], logs_available=True, log_excerpt="runner lost connection"))
        self.assertEqual(result["classification"], "INFRASTRUCTURE")
        self.assertFalse(result["repair_plan_allowed"])

    def test_source_failure_only_allows_plan_not_execution(self):
        result = classify(evidence(steps=[], logs_available=True, log_excerpt="Compilation failed: error: unresolved reference"))
        self.assertEqual(result["classification"], "SOURCE_OR_TEST_FAILURE")
        self.assertTrue(result["repair_plan_allowed"])
        self.assertEqual(result["status"], "DIAGNOSIS_ONLY")

    def test_success_never_creates_repair(self):
        result = classify(evidence(conclusion="success", steps=[]))
        self.assertEqual(result["classification"], "NO_FAILURE_REPORTED")
        self.assertFalse(result["repair_plan_allowed"])

    def test_rejects_unknown_fields(self):
        with self.assertRaises(ValueError):
            classify(evidence(shell_command="echo unsafe"))

    def test_rejects_oversized_excerpt(self):
        with self.assertRaises(ValueError):
            classify(evidence(log_excerpt="x" * 20001, steps=[], logs_available=True))

if __name__ == "__main__":
    unittest.main()
