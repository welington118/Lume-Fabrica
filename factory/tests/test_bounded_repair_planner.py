import unittest
from factory.scripts.plan_bounded_repair import create_plan

def request(**updates):
    data = {
        "schema_version": 1, "failure_id": "android-compile-001",
        "attempt_number": 1, "max_attempts": 2,
        "baseline_commit": "a" * 40, "evidence_sha256": "b" * 64,
        "diagnosis": {"classification": "SOURCE_OR_TEST_FAILURE", "status": "DIAGNOSIS_ONLY", "repair_plan_allowed": True},
        "allowed_paths": ["factory/scripts/example.py"],
        "targeted_test_ids": ["test:compile-unit"],
        "regression_suite_ids": ["suite:factory-regression"],
        "independent_verifier": {"verifier_id": "reviewer-01", "role": "independent-reviewer"}
    }
    data.update(updates)
    return data

class BoundedRepairPlannerTests(unittest.TestCase):
    def test_creates_plan_without_execution(self):
        plan = create_plan(request())
        self.assertEqual(plan["status"], "PLANNED_NOT_EXECUTED")
        self.assertFalse(plan["execution_started"])
        self.assertFalse(plan["source_modified"])
        self.assertFalse(plan["tests_executed"])
        self.assertFalse(plan["merge_or_release"])

    def test_second_and_final_attempt_is_allowed_as_plan(self):
        self.assertEqual(create_plan(request(attempt_number=2))["attempt_number"], 2)

    def test_third_attempt_is_rejected(self):
        with self.assertRaises(ValueError):
            create_plan(request(attempt_number=3))

    def test_infrastructure_diagnosis_is_rejected(self):
        diagnosis = {"classification": "INFRASTRUCTURE", "status": "DIAGNOSIS_ONLY", "repair_plan_allowed": False}
        with self.assertRaises(ValueError):
            create_plan(request(diagnosis=diagnosis))

    def test_absolute_path_is_rejected(self):
        with self.assertRaises(ValueError):
            create_plan(request(allowed_paths=["/etc/passwd"]))

    def test_path_traversal_is_rejected(self):
        with self.assertRaises(ValueError):
            create_plan(request(allowed_paths=["factory/../../main"]))

    def test_non_factory_path_is_rejected(self):
        with self.assertRaises(ValueError):
            create_plan(request(allowed_paths=[".github/workflows/build.yml"]))

    def test_shell_command_field_is_rejected(self):
        data = request()
        data["command"] = "rm -rf /"
        with self.assertRaises(ValueError):
            create_plan(data)

    def test_missing_regression_suite_is_rejected(self):
        with self.assertRaises(ValueError):
            create_plan(request(regression_suite_ids=[]))

    def test_verifier_must_be_independent(self):
        with self.assertRaises(ValueError):
            create_plan(request(independent_verifier={"verifier_id":"same-agent","role":"author"}))

if __name__ == "__main__":
    unittest.main()
