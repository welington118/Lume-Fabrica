import json
import unittest
from pathlib import Path
from factory.scripts.plan_cooperative_workflow import plan_workflow, validate_graph

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = json.loads((ROOT / "orchestration/worker-capability-matrix.json").read_text(encoding="utf-8"))

class CooperativeWorkflowTests(unittest.TestCase):
    def test_dependency_order_and_parallel_fanout(self):
        workflow = {"workflow_id": "cross-platform-demo", "project_id": "demo", "tasks": [
            {"task_id": "android-tests", "depends_on": ["shared-core"], "target_platform": "android", "phase": "runtime-test", "parallel_group": "target-validation"},
            {"task_id": "windows-tests", "depends_on": ["shared-core"], "target_platform": "windows", "phase": "runtime-test", "parallel_group": "target-validation"},
            {"task_id": "shared-core", "target_platform": "linux", "phase": "static-analysis", "required_capabilities": ["portable-static-analysis"], "parallel_group": "foundation"}]}
        result = plan_workflow(workflow, REGISTRY)
        self.assertEqual(result["task_order"][0], "shared-core")
        self.assertEqual(result["parallel_groups"][1]["task_ids"], ["android-tests", "windows-tests"])
        self.assertFalse(result["execution_started"])

    def test_unknown_dependency_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "unknown task"):
            validate_graph({"tasks": [{"task_id": "a", "depends_on": ["missing"]}]})

    def test_cycle_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "cycle"):
            validate_graph({"tasks": [{"task_id": "a", "depends_on": ["b"]}, {"task_id": "b", "depends_on": ["a"]}]})

    def test_duplicate_task_id_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            validate_graph({"tasks": [{"task_id": "a"}, {"task_id": "a"}]})

    def test_empty_task_list_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "non-empty"):
            validate_graph({"tasks": []})

if __name__ == "__main__":
    unittest.main()
