"""Config dentro da cópia isolada bloqueia aider/opencode (sem spawn)."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

from lume_fabrica.executors import (  # noqa: E402
    AiderExecutor, ExecutionRequest, ExecutionStatus, IsolationProof,
    OpenCodeExecutor, find_copy_config_hazards)

PROOF = IsolationProof(True, True, "sandbox-fake")


class Runner:
    def __init__(self):
        self.calls = []

    def __call__(self, argv, cwd, timeout, env=None):
        self.calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, "Cost: $0.00", "")


class ConfigCopiaGateTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "Main.kt").write_text("x")

    def run_both(self):
        results = []
        for cls, model, kw in (
                (AiderExecutor, "ollama_chat/local", {}),
                (OpenCodeExecutor, "ollama/local",
                 {"pinned_version": "1.0.0"})):
            runner = Runner()
            req = ExecutionRequest(
                1, "corrigir", str(self.root), files=("Main.kt",),
                model=model, allow_unknown_cost=True,
                requires_approval=False,
                current_branch="dev/x", target_branch="dev/x")
            ex = cls(runner=runner, which=lambda _: "/fake/bin",
                     changed_files=lambda _wd: ("Main.kt",),
                     isolation=PROOF, isolated_root=self.root, **kw)
            results.append((ex.execute(req), runner))
        return results

    def assert_blocked(self):
        for result, runner in self.run_both():
            self.assertEqual(result.status, ExecutionStatus.BLOCKED_POLICY)
            self.assertIn("config dentro da cópia", result.error)
            self.assertEqual(runner.calls, [])

    def test_copia_limpa_passa(self):
        self.assertEqual(find_copy_config_hazards(self.root), ())
        for result, runner in self.run_both():
            self.assertTrue(result.ok)
            self.assertEqual(len(runner.calls), 1)

    def test_aider_conf_bloqueia(self):
        (self.root / ".aider.conf.yml").write_text("model: pago\n")
        self.assert_blocked()

    def test_opencode_json_bloqueia(self):
        (self.root / "opencode.json").write_text("{}")
        self.assert_blocked()

    def test_git_config_bloqueia(self):
        (self.root / ".git").mkdir()
        (self.root / ".git" / "config").write_text("[remote]\n")
        self.assertIn(".git", find_copy_config_hazards(self.root))
        self.assert_blocked()

    def test_config_aninhada_e_env_bloqueiam(self):
        sub = self.root / "app"
        sub.mkdir()
        (sub / ".env.local").write_text("x")
        (sub / "opencode.jsonc").write_text("{}")
        hazards = find_copy_config_hazards(self.root)
        self.assertEqual(len(hazards), 2)
        self.assert_blocked()

    def test_opencode_dir_bloqueia(self):
        (self.root / ".opencode").mkdir()
        self.assert_blocked()


if __name__ == "__main__":
    unittest.main()
