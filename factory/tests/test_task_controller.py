import json
import unittest
from pathlib import Path

from factory.scripts.task_controller import build_plan


class TaskControllerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parents[1]
        cls.profiles = json.loads((root / "knowledge" / "agent-profiles.json").read_text(encoding="utf-8"))
        cls.catalog = json.loads((root / "knowledge" / "skill-catalog.json").read_text(encoding="utf-8"))

    def task(self, task_id="task-a01", priority=3, dependencies=None, task_type="research", **updates):
        item = {
            "task_id": task_id,
            "task_type": task_type,
            "goal": "Plan a scoped Lume 2 task",
            "repository": "welington118/Lume2-Launcher",
            "priority": priority,
            "dependencies": dependencies or [],
        }
        item.update(updates)
        return item

    def document(self, tasks):
        return {"schema_version": 1, "repository": "welington118/Lume2-Launcher", "tasks": tasks}

    def plan(self, tasks):
        return build_plan(self.document(tasks), self.profiles, self.catalog)

    def test_builds_plan_without_execution(self):
        result = self.plan([self.task()])
        self.assertEqual(result["status"], "plan_only_not_executable")
        self.assertFalse(result["execution_started"])
        self.assertFalse(result["execution_allowed"])
        self.assertEqual(result["tasks"][0]["route"]["profile_id"], "researcher")

    def test_orders_dependencies_before_dependents(self):
        tasks = [
            self.task("task-c03", dependencies=["task-a01"]),
            self.task("task-a01"),
            self.task("task-b02", priority=1),
        ]
        result = self.plan(tasks)
        ids = [item["task_id"] for item in result["tasks"]]
        self.assertLess(ids.index("task-a01"), ids.index("task-c03"))
        self.assertLess(ids.index("task-b02"), ids.index("task-c03"))

    def test_priority_breaks_ties_among_ready_tasks(self):
        result = self.plan([
            self.task("task-z99", priority=4),
            self.task("task-b02", priority=1),
            self.task("task-a01", priority=2),
        ])
        self.assertEqual([x["task_id"] for x in result["tasks"]], ["task-b02", "task-a01", "task-z99"])

    def test_order_is_deterministic_for_reordered_input(self):
        first = self.plan([self.task("task-z99", priority=2), self.task("task-a01", priority=2)])
        second = self.plan([self.task("task-a01", priority=2), self.task("task-z99", priority=2)])
        self.assertEqual(
            [x["task_id"] for x in first["tasks"]],
            [x["task_id"] for x in second["tasks"]],
        )

    def test_rejects_duplicate_task_ids(self):
        result = self.plan([self.task("task-a01"), self.task("task-a01")])
        self.assertEqual(result["status"], "rejected")
        self.assertTrue(any("duplicate task_id" in error for error in result["errors"]))

    def test_rejects_missing_dependency(self):
        result = self.plan([self.task(dependencies=["task-missing"])])
        self.assertEqual(result["status"], "rejected")
        self.assertTrue(any("missing dependencies" in error for error in result["errors"]))

    def test_rejects_dependency_cycle(self):
        result = self.plan([
            self.task("task-a01", dependencies=["task-b02"]),
            self.task("task-b02", dependencies=["task-a01"]),
        ])
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(result["reason"], "dependency cycle detected")

    def test_rejects_unknown_task_type(self):
        result = self.plan([self.task(task_type="production_deploy")])
        self.assertEqual(result["status"], "rejected")

    def test_rejects_other_repository(self):
        result = self.plan([self.task(repository="other/project")])
        self.assertEqual(result["status"], "rejected")

    def test_rejects_invalid_priority(self):
        result = self.plan([self.task(priority=True)])
        self.assertEqual(result["status"], "rejected")

    def test_rejects_extra_document_field(self):
        document = self.document([self.task()])
        document["auto_execute"] = True
        result = build_plan(document, self.profiles, self.catalog)
        self.assertEqual(result["status"], "rejected")

    def test_rejects_empty_task_list(self):
        result = self.plan([])
        self.assertEqual(result["status"], "rejected")

    def test_non_object_document_is_rejected(self):
        result = build_plan([], self.profiles, self.catalog)
        self.assertEqual(result["status"], "rejected")


if __name__ == "__main__":
    unittest.main()
