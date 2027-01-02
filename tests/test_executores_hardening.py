"""Hardening dos executores (mock/fake runner; nenhum binário real)."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

from lume_fabrica.executors import (
    AiderExecutor, ExecutionRequest, ExecutionStatus, IsolationProof,
    MockExecutor, MockOutcome, redact, run_gated)
from lume_fabrica.models import ApprovalStatus, Project
from lume_fabrica.store import Store


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "ok.kt").write_text("x")

    def tearDown(self):
        self.tmp.cleanup()

    def request(self, **kw):
        data = {"task_id": 1, "instruction": "corrigir X",
                "workdir": str(self.root)}
        data.update(kw)
        return ExecutionRequest(**data)


class ValidationTest(Base):
    def test_tipos_e_custo_finito(self):
        for bad in ({"task_id": 0}, {"task_id": True}, {"task_id": "1"},
                    {"timeout_seconds": True}, {"timeout_seconds": 1.5},
                    {"max_cost_usd": float("nan")},
                    {"max_cost_usd": float("inf")},
                    {"max_cost_usd": True},
                    {"allow_unknown_cost": "false"},
                    {"requires_approval": "false"},
                    {"approval_action": "  "},
                    {"instruction": "--yes-always"},
                    {"model": "--yes-always"}, {"model": " modelo "}):
            with self.assertRaises(ValueError, msg=str(bad)):
                self.request(**bad).validate()

    def test_files_flag_symlink_e_vazio(self):
        outside = Path(tempfile.mkdtemp()) / "fora.kt"
        outside.write_text("y")
        (self.root / "link.kt").symlink_to(outside)
        for files in (("--yes-always",), ("link.kt",), ("",), (".",),
                      ("ok.kt", "--force")):
            with self.assertRaises(ValueError, msg=str(files)):
                self.request(files=files).validate()
        self.request(files=("ok.kt", "novo.kt")).validate()  # válido


class CostAndRedactTest(Base):
    def test_parse_cost_nao_subestima(self):
        aider = AiderExecutor(runner=lambda *a: None, which=lambda _: "/fake")
        self.assertEqual(aider.parse_cost("Cost: $1,234.56"), 1234.56)
        self.assertEqual(
            aider.parse_cost("Cost: $0.10 ... Total: $9.99"), 9.99)
        self.assertIsNone(aider.parse_cost("sem custo"))

    def test_redact_aspas_e_padroes_conhecidos(self):
        fake_bearer = "Bearer " + "a" * 24
        fake_pat = "github_pat_" + "b" * 24
        text = redact("pass" + "word: 'minha senha longa' " + fake_bearer + " " + fake_pat)
        self.assertNotIn("senha longa", text)
        self.assertNotIn("a" * 24, text)
        self.assertNotIn("b" * 24, text)
        self.assertIn("[REDACTED]", text)


class RunnerFailureTest(Base):
    def aider(self, runner, **kw):
        kw.setdefault("isolation",
                      IsolationProof(True, True, "sandbox-fake-teste"))
        kw.setdefault("isolated_root", self.root)
        kw.setdefault("changed_files", lambda _wd: ("ok.kt",))
        return AiderExecutor(runner=runner, which=lambda _: "/fake", **kw)

    def aider_request(self, **kw):
        kw.setdefault("files", ("ok.kt",))
        kw.setdefault("model", "ollama_chat/modelo")
        kw.setdefault("current_branch", "dev/fabrica-local")
        kw.setdefault("target_branch", "dev/fabrica-local")
        return self.request(**kw)

    def test_runner_oserror_vira_evidencia_failed(self):
        def boom(argv, cwd, timeout, env=None):
            raise PermissionError("sem permissao")

        result = self.aider(boom).execute(
            self.aider_request(allow_unknown_cost=True))
        self.assertEqual(result.status, ExecutionStatus.FAILED)
        self.assertIsNone(result.evidence.exit_code)
        self.assertIn("PermissionError", result.evidence.stderr_tail)

    def test_changed_files_oserror_preserva_evidencia(self):
        def ok(argv, cwd, timeout, env=None):
            return subprocess.CompletedProcess(argv, 0, "feito", "")

        def boom(_workdir):
            raise OSError("git falhou")

        result = self.aider(ok, changed_files=boom).execute(
            self.aider_request(allow_unknown_cost=True))
        self.assertEqual(result.status, ExecutionStatus.BLOCKED_POLICY)
        self.assertFalse(result.evidence.files_changed_known)
        self.assertEqual(result.evidence.files_changed, ())

    def test_mock_incoerente_rejeitado(self):
        for outcome in (MockOutcome(cost_usd=-1),
                        MockOutcome(cost_usd=float("nan")),
                        MockOutcome(exit_code=1)):  # SUCCESS + exit 1
            with self.assertRaises(ValueError):
                MockExecutor([outcome]).execute(self.request())


class ApprovalBindingTest(Base):
    def test_aprovacao_vincula_executor_e_custo_desconhecido(self):
        store = Store(self.root / "fabrica.db")
        try:
            store.add_project(Project(
                id="p", name="P", repository="welington118/Lume-Fabrica",
                authorized_branch="dev", local_path=str(self.root)))
            task_id = store.create_task(
                project_id="p", agent_id="kotlin-java", title="Implementar",
                kind="implement")
            mock = MockExecutor()
            req = self.request(task_id=task_id)
            first = run_gated(store, mock, req)
            self.assertEqual(first.status, ExecutionStatus.WAITING_APPROVAL)
            pending = store.list_approvals(ApprovalStatus.PENDING)
            store.decide_approval(pending[0].id, "approve",
                                  decided_by="Welington")
            # Mesma instrução, outro executor: aprovação do mock não vale.
            aider = AiderExecutor(
                runner=lambda argv, cwd, t: subprocess.CompletedProcess(
                    argv, 0, "ok", ""),
                which=lambda _: "/fake")
            other = run_gated(store, aider, req)
            # Aider metered com teto 0/sem opt-in: bloqueia por custo antes
            # de pedir/consumir aprovação (aprovação não furaria o teto).
            self.assertEqual(other.status, ExecutionStatus.BLOCKED_COST)
            # Nem o mesmo executor com allow_unknown_cost ligado depois.
            changed = run_gated(store, mock,
                                self.request(task_id=task_id,
                                             allow_unknown_cost=True))
            self.assertEqual(changed.status, ExecutionStatus.WAITING_APPROVAL)
            self.assertEqual(mock.calls, [])
            # A aprovação original continua válida p/ o pedido original.
            self.assertTrue(run_gated(store, mock, req).ok)
            self.assertEqual(len(mock.calls), 1)
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()
