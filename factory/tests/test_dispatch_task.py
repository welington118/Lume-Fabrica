import json
import unittest
from pathlib import Path

from factory.scripts.dispatch_task import TASK_ROUTES, dispatch_task, registered_repositories


class DispatchTaskTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parents[1]
        cls.profiles = json.loads((root / "knowledge" / "agent-profiles.json").read_text(encoding="utf-8"))
        cls.catalog = json.loads((root / "knowledge" / "skill-catalog.json").read_text(encoding="utf-8"))

    def task(self, task_type="research", **updates):
        value = {
            "task_id": "task-001",
            "task_type": task_type,
            "goal": "Inspect a scoped Lume 2 change",
            "repository": "welington118/Lume2-Launcher",
        }
        value.update(updates)
        return value

    def test_every_route_resolves_to_one_profile(self):
        ids = {p["id"] for p in self.profiles["profiles"]}
        self.assertTrue(set(TASK_ROUTES.values()).issubset(ids))

    def test_lume2_repository_is_loaded_from_project_registry(self):
        self.assertIn("welington118/Lume2-Launcher", registered_repositories())

    def test_research_routes_to_researcher_without_execution(self):
        result = dispatch_task(self.task(), self.profiles, self.catalog)
        self.assertEqual(result["profile_id"], "researcher")
        self.assertEqual(result["status"], "plan_only_not_executable")
        self.assertFalse(result["execution_started"])

    def test_android_change_routes_to_android_developer(self):
        result = dispatch_task(self.task("android_change"), self.profiles, self.catalog)
        self.assertEqual(result["profile_id"], "android_developer")
        self.assertFalse(result["execution_started"])

    def test_rejects_unknown_task_type(self):
        result = dispatch_task(self.task("deploy_production"), self.profiles, self.catalog)
        self.assertEqual(result["status"], "rejected")

    def test_rejects_unregistered_repository(self):
        result = dispatch_task(self.task(repository="someone/else"), self.profiles, self.catalog)
        self.assertEqual(result["status"], "rejected")

    def test_factory_repository_is_not_implicitly_a_project(self):
        result = dispatch_task(
            self.task(repository="welington118/Lume-Fabrica"), self.profiles, self.catalog
        )
        self.assertEqual(result["status"], "rejected")

    def test_rejects_extra_fields(self):
        result = dispatch_task(self.task(extra="unexpected"), self.profiles, self.catalog)
        self.assertEqual(result["status"], "rejected")

    def test_rejects_missing_profile(self):
        doc = json.loads(json.dumps(self.profiles))
        doc["profiles"] = [p for p in doc["profiles"] if p["id"] != "researcher"]
        result = dispatch_task(self.task(), doc, self.catalog)
        self.assertEqual(result["status"], "rejected")

    def test_rejects_missing_skill(self):
        doc = json.loads(json.dumps(self.catalog))
        doc["skills"] = [s for s in doc["skills"] if s["id"] != "github.repository_read"]
        result = dispatch_task(self.task(), self.profiles, doc)
        self.assertEqual(result["status"], "rejected")

    def test_non_object_is_rejected(self):
        self.assertEqual(dispatch_task([], self.profiles, self.catalog)["status"], "rejected")


if __name__ == "__main__":
    unittest.main()
