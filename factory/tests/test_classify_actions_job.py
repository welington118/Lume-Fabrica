import unittest

from factory.scripts.classify_actions_job import classify_job


class ClassifyActionsJobTests(unittest.TestCase):
    def test_completed_failure_without_runner_is_not_allocated(self):
        result = classify_job({
            "status": "completed", "conclusion": "failure",
            "runner_id": 0, "runner_name": "", "steps": []
        })
        self.assertEqual(result["classification"], "RUNNER_NOT_ALLOCATED")
        self.assertFalse(result["execution_verified"])

    def test_queued_job_without_runner_is_waiting(self):
        result = classify_job({
            "status": "queued", "conclusion": None,
            "runner_id": 0, "runner_name": "", "steps": []
        })
        self.assertEqual(result["classification"], "WAITING_FOR_RUNNER")

    def test_missing_steps_with_assigned_runner_is_unverified(self):
        result = classify_job({
            "status": "completed", "conclusion": "failure",
            "runner_id": 22, "runner_name": "ubuntu-runner", "steps": []
        })
        self.assertEqual(result["classification"], "INSUFFICIENT_EVIDENCE")

    def test_real_failed_step_is_step_failure(self):
        result = classify_job({
            "status": "completed", "conclusion": "failure",
            "runner_id": 22, "runner_name": "ubuntu-runner",
            "steps": [{"name": "pytest", "conclusion": "failure"}]
        })
        self.assertEqual(result["classification"], "STEP_FAILURE")
        self.assertTrue(result["execution_verified"])

    def test_all_success_steps_are_passed(self):
        result = classify_job({
            "status": "completed", "conclusion": "success",
            "runner_id": 22, "runner_name": "ubuntu-runner",
            "steps": [
                {"name": "checkout", "conclusion": "success"},
                {"name": "tests", "conclusion": "success"}
            ]
        })
        self.assertEqual(result["classification"], "PASSED")

    def test_empty_steps_never_pass(self):
        result = classify_job({
            "status": "completed", "conclusion": "success",
            "runner_id": 22, "runner_name": "ubuntu-runner", "steps": []
        })
        self.assertNotEqual(result["classification"], "PASSED")

    def test_rejects_invalid_steps_type(self):
        result = classify_job({"steps": {}})
        self.assertEqual(result["classification"], "INVALID_INPUT")

    def test_rejects_non_object(self):
        result = classify_job([])
        self.assertEqual(result["classification"], "INVALID_INPUT")


if __name__ == "__main__":
    unittest.main()
