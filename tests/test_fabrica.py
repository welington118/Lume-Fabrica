import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

from lume_fabrica.dashboard import render_dashboard
from lume_fabrica.models import Project, TaskStatus
from lume_fabrica.orchestrator import Orchestrator, analyze_project_path
from lume_fabrica.security import PolicyError, assert_branch_writable, assert_command_safe, scan_text_for_secrets
from lume_fabrica.store import Store


class FabricaTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = Store(self.root / "fabrica.db")
        self.project = Project(
            id="lume-launcher", name="Lume Launcher",
            repository="welington118/Lume2-Launcher",
            authorized_branch="dev/isolada", local_path=str(self.root / "app"),
        )
        app = self.root / "app"
        (app / "app/src/main").mkdir(parents=True)
        (app / "build.gradle.kts").write_text("// gradle\n", encoding="utf-8")
        (app / "app/src/main/AndroidManifest.xml").write_text("<manifest/>\n", encoding="utf-8")
        (app / "Main.kt").write_text("fun main() {}\n", encoding="utf-8")

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_cycle_is_idempotent_and_runs_to_completion(self):
        orchestrator = Orchestrator(self.store)
        first = orchestrator.create_cycle(self.project, cycle_id="ciclo-1")
        second = orchestrator.create_cycle(self.project, cycle_id="ciclo-1")
        self.assertEqual(first, second)
        results = orchestrator.run_until_idle()
        self.assertEqual(len(results), len(first))
        self.assertTrue(all(r["status"] == "done" for r in results))
        self.assertEqual(self.store.status()["tasks_by_status"], {"done": len(first)})

    def test_dependencies_block_until_previous_task_finishes(self):
        self.store.add_project(self.project)
        first = self.store.create_task(project_id=self.project.id, agent_id="architecture",
                                       title="A", kind="analyze")
        second = self.store.create_task(project_id=self.project.id, agent_id="tests",
                                        title="B", kind="test-plan", depends_on=[first])
        claimed = self.store.claim_next_task()
        self.assertEqual(claimed.id, first)
        self.assertIsNone(self.store.claim_next_task())
        self.store.complete_task(first, {"ok": True})
        self.assertEqual(self.store.claim_next_task().id, second)

    def test_retry_limit_prevents_infinite_loop(self):
        self.store.add_project(self.project)
        task_id = self.store.create_task(project_id=self.project.id, agent_id="diagnostics",
                                         title="Falha", kind="diagnose", max_attempts=2)
        for expected in (TaskStatus.PENDING, TaskStatus.FAILED):
            claimed = self.store.claim_next_task()
            self.assertEqual(claimed.id, task_id)
            self.assertEqual(self.store.fail_task(task_id, "erro de teste", backoff_seconds=0), expected)
        self.assertIsNone(self.store.claim_next_task())

    def test_interrupted_task_is_recovered(self):
        self.store.add_project(self.project)
        task_id = self.store.create_task(project_id=self.project.id, agent_id="orchestrator",
                                         title="Interrompida", kind="plan")
        self.assertEqual(self.store.claim_next_task().id, task_id)
        self.assertEqual(self.store.recover_interrupted(stale_after_minutes=0), 1)
        self.assertEqual(self.store.get_task(task_id).status, TaskStatus.PENDING)

    def test_security_policy(self):
        with self.assertRaises(PolicyError):
            assert_branch_writable("main")
        with self.assertRaises(PolicyError):
            assert_branch_writable("PLAY")
        assert_branch_writable("lume-fabrica/lume-launcher")
        with self.assertRaises(PolicyError):
            assert_command_safe("rm -rf /tmp/algo")
        self.assertIn("github-token", scan_text_for_secrets("ghp_" + "a" * 30))

    def test_analysis_and_dashboard(self):
        analysis = analyze_project_path(Path(self.project.local_path))
        self.assertTrue(analysis["is_android"])
        self.assertEqual(analysis["files"], 3)
        self.store.add_project(self.project)
        html = render_dashboard(self.store.status())
        self.assertIn("Lume Launcher", html)
        self.assertIn("Orquestrador central", html)


if __name__ == "__main__":
    unittest.main()
