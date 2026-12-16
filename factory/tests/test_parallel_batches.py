import unittest
from factory.scripts.plan_parallel_batches import plan_batches

class ParallelBatchPlannerTests(unittest.TestCase):
    def test_independent_tasks_share_a_batch(self):
        result = plan_batches({"tasks": [
            {"task_id": "android", "target_platform": "android"},
            {"task_id": "windows", "target_platform": "windows"},
            {"task_id": "linux", "target_platform": "linux"}]})
        self.assertEqual(result["batches"][0]["task_ids"], ["android", "linux", "windows"])
        self.assertFalse(result["execution_started"])

    def test_dependencies_create_a_barrier(self):
        result = plan_batches({"tasks": [
            {"task_id": "android-tests", "depends_on": ["shared"], "target_platform": "android"},
            {"task_id": "shared", "target_platform": "linux"}]})
        self.assertEqual(result["batches"][0]["task_ids"], ["shared"])
        self.assertEqual(result["batches"][1]["task_ids"], ["android-tests"])

    def test_global_parallel_limit(self):
        result = plan_batches({"max_parallel": 2, "tasks": [
            {"task_id": "a", "target_platform": "linux"}, {"task_id": "b", "target_platform": "windows"},
            {"task_id": "c", "target_platform": "android"}]})
        self.assertEqual([len(batch["task_ids"]) for batch in result["batches"]], [2, 1])

    def test_per_platform_limit(self):
        result = plan_batches({"max_parallel": 4, "per_platform_limit": {"android": 1}, "tasks": [
            {"task_id": "a", "target_platform": "android"}, {"task_id": "b", "target_platform": "android"},
            {"task_id": "c", "target_platform": "windows"}]})
        self.assertEqual(result["batches"][0]["task_ids"], ["a", "c"])

    def test_exclusive_resource_key(self):
        result = plan_batches({"tasks": [
            {"task_id": "a", "target_platform": "linux", "exclusive_key": "shared-workspace"},
            {"task_id": "b", "target_platform": "windows", "exclusive_key": "shared-workspace"},
            {"task_id": "c", "target_platform": "android"}]})
        self.assertEqual(result["batches"][0]["task_ids"], ["a", "c"])

    def test_priority_is_deterministic(self):
        result = plan_batches({"max_parallel": 1, "tasks": [
            {"task_id": "low", "target_platform": "linux", "priority": 10},
            {"task_id": "high", "target_platform": "linux", "priority": 90}]})
        self.assertEqual(result["task_order"], ["high", "low"])

    def test_unknown_dependency_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "unknown task"):
            plan_batches({"tasks": [{"task_id": "a", "target_platform": "linux", "depends_on": ["missing"]}]})

    def test_cycle_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "cycle"):
            plan_batches({"tasks": [
                {"task_id": "a", "target_platform": "linux", "depends_on": ["b"]},
                {"task_id": "b", "target_platform": "windows", "depends_on": ["a"]}]})

    def test_invalid_parallel_limit_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "max_parallel"):
            plan_batches({"max_parallel": 0, "tasks": [{"task_id": "a", "target_platform": "linux"}]})

    def test_unknown_fields_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "unsupported"):
            plan_batches({"tasks": [{"task_id": "a", "target_platform": "linux", "shell": "no"}]})

if __name__ == "__main__":
    unittest.main()
