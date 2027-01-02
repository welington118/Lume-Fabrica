import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from lume_fabrica.executors import (
    AiderExecutor, ExecutionRequest, ExecutionStatus, IsolationProof,
    MockExecutor, MockOutcome, run_gated)
from lume_fabrica.models import Project
from lume_fabrica.store import Store


class Proc:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


class ExecutorEvidenciaMalformadaTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.wd = self.tmp.name
        Path(self.wd, "a.txt").write_text("x")

    def request(self, **kw):
        kw.setdefault("allow_unknown_cost", True)
        kw.setdefault("requires_approval", False)
        kw.setdefault("files", ("a.txt",))
        kw.setdefault("model", "ollama_chat/modelo")
        kw.setdefault("current_branch", "dev/fabrica-local")
        kw.setdefault("target_branch", "dev/fabrica-local")
        return ExecutionRequest(1, "faz algo", self.wd, **kw)

    def aider(self, runner, **kw):
        kw.setdefault("isolation",
                      IsolationProof(True, True, "sandbox-fake-teste"))
        kw.setdefault("isolated_root", self.wd)
        kw.setdefault("changed_files", lambda _wd: ("a.txt",))
        kw.setdefault("which", lambda _: "/fake/aider")
        executor = AiderExecutor(runner=runner, **kw)
        executor.available = lambda: True
        return executor

    def test_timeout_bytes_invalidos_nao_quebra_evidencia(self):
        def runner(argv, cwd, timeout, env=None):
            raise subprocess.TimeoutExpired(
                argv, timeout, output=b"\xff\xfe ok", stderr=b"\xff")
        result = self.aider(runner).execute(self.request())
        self.assertEqual(result.status, ExecutionStatus.TIMEOUT)
        self.assertIn("ok", result.evidence.stdout_tail)

    def test_runner_malformado_nao_vira_sucesso(self):
        result = self.aider(
            lambda a, c, t, e=None: Proc(returncode="0", stdout=None)).execute(
                self.request())
        self.assertEqual(result.status, ExecutionStatus.FAILED)
        self.assertIsNone(result.evidence.exit_code)

    def test_changed_files_string_e_segredo(self):
        result = self.aider(
            lambda a, c, t, e=None: Proc(stdout="Cost: $0"),
            changed_files=lambda w: "abc.txt").execute(self.request())
        self.assertEqual(result.status, ExecutionStatus.BLOCKED_POLICY)
        self.assertEqual(result.evidence.files_changed, ())
        self.assertFalse(result.evidence.files_changed_known)
        result = self.aider(
            lambda a, c, t, e=None: Proc(stdout="Cost: $0"),
            changed_files=lambda w: ("api_" + "key=ficticio123.txt",)).execute(
                self.request())
        self.assertNotIn("ficticio123", result.evidence.files_changed[0])

    def test_custo_gigante_bloqueia_sem_inf_na_evidencia(self):
        result = self.aider(
            lambda a, c, t, e=None: Proc(stdout="Cost: $" + "9" * 400)).execute(
                self.request(max_cost_usd=10))
        self.assertEqual(result.status, ExecutionStatus.BLOCKED_COST)
        self.assertIsNone(result.evidence.cost_usd)
        json.dumps(result.to_dict(), allow_nan=False)

    def test_mock_outcome_malformado_recusado(self):
        for outcome in (MockOutcome(stdout=None),
                        MockOutcome(files_changed="abc"),
                        MockOutcome(status="success"),
                        MockOutcome(exit_code=True)):
            with self.assertRaises(ValueError):
                MockExecutor([outcome]).execute(self.request())

    def test_aprovacao_nao_queima_se_executor_indisponivel(self):
        store = Store(Path(self.wd) / "fabrica.db")
        store.add_project(Project(
            id="p1", name="P", repository="owner/repo",
            authorized_branch="dev/x"))
        task_id = store.create_task(
            project_id="p1", agent_id="architecture", title="t",
            kind="analyze")
        aider = AiderExecutor(which=lambda _: None)
        request = ExecutionRequest(
            task_id, "faz algo", self.wd, allow_unknown_cost=True)
        result = run_gated(store, aider, request)
        self.assertEqual(result.status, ExecutionStatus.UNAVAILABLE)
        self.assertEqual(store.status()["approvals_by_status"], {})


if __name__ == "__main__":
    unittest.main()
