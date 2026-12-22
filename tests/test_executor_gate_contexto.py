"""Gate local: provider, contexto branch/destino e binário absoluto."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

from lume_fabrica.executors import (  # noqa: E402
    AiderExecutor, ExecutionRequest, ExecutionStatus, IsolationProof,
    OpenCodeExecutor)

PROOF = IsolationProof(True, True, "sandbox-fake-teste")


class GateContextoTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "Main.kt").write_text("x")
        self.calls = []

    def runner(self, argv, cwd, timeout, env=None):
        self.calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, "Cost: $0", "")

    def request(self, **kw):
        kw.setdefault("allow_unknown_cost", True)
        kw.setdefault("requires_approval", False)
        kw.setdefault("files", ("Main.kt",))
        kw.setdefault("model", "ollama_chat/modelo")
        kw.setdefault("current_branch", "dev/fabrica-local")
        kw.setdefault("target_branch", "dev/fabrica-local")
        return ExecutionRequest(1, "corrigir X", str(self.root), **kw)

    def aider(self, **kw):
        kw.setdefault("which", lambda _: "/fake/aider")
        kw.setdefault("changed_files", lambda _wd: ("Main.kt",))
        return AiderExecutor(runner=self.runner, isolation=PROOF,
                             isolated_root=self.root, **kw)

    def test_provider_changed_files_obrigatorio_gate_local(self):
        for executor in (
                self.aider(changed_files=None),
                OpenCodeExecutor(
                    runner=self.runner, which=lambda _: "/fake/opencode",
                    isolation=PROOF, isolated_root=self.root,
                    pinned_version="1.2.3")):
            req = self.request(
                model="ollama_chat/modelo" if executor.name == "aider"
                else "ollama/modelo")
            result = executor.execute(req)
            self.assertEqual(result.status, ExecutionStatus.BLOCKED_POLICY)
            self.assertIn("changed_files obrigatório", result.error)
        self.assertEqual(self.calls, [])

    def test_contexto_branch_obrigatorio_e_aprovacao_vinculada(self):
        for kw in ({"current_branch": ""}, {"target_branch": ""}):
            result = self.aider().execute(self.request(**kw))
            self.assertEqual(result.status, ExecutionStatus.BLOCKED_POLICY)
            self.assertIn("contexto de branch", result.error)
        self.assertEqual(self.calls, [])
        payload = self.request().approval_payload()
        self.assertEqual(payload["current_branch"], "dev/fabrica-local")
        self.assertEqual(payload["target_branch"], "dev/fabrica-local")
        for kw in ({"current_branch": "main"},
                   {"target_branch": "origin/PLAY"},
                   {"target_branch": "dev com espaco"}):
            with self.assertRaises(ValueError, msg=str(kw)):
                self.request(**kw).validate()

    def test_binario_absoluto_fora_do_workdir(self):
        result = self.aider().execute(self.request())
        self.assertTrue(result.ok)
        self.assertEqual(self.calls[0][0], "/fake/aider")
        self.calls.clear()
        for which in (lambda _: "aider",
                      lambda _: "./aider",
                      lambda _: str(self.root / "aider")):
            result = self.aider(which=which).execute(self.request())
            self.assertIn(result.status, (ExecutionStatus.UNAVAILABLE,
                                          ExecutionStatus.BLOCKED_POLICY))
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
