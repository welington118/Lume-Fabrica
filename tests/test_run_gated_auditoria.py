"""Auditoria run_gated x execute: adapter explosivo/malformado."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

from lume_fabrica.executors import (  # noqa: E402
    CostMode, ExecutionRequest, ExecutionStatus, MockExecutor, run_gated)


class StoreExplosivo:
    def __getattr__(self, name):
        raise AssertionError(f"store não devia ser tocado: {name}")


class AdapterBase:
    name = "fake"
    cost_mode = CostMode.ZERO
    requires_human_approval = False

    def available(self):
        return True

    def execute(self, request):
        return MockExecutor().execute(request)


class RunGatedAuditoriaTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def request(self):
        return ExecutionRequest(
            1, "corrigir", str(self.root), requires_approval=False,
            current_branch="dev/x", target_branch="dev/x")

    def test_available_explosivo_bloqueia_sem_store(self):
        adapter = AdapterBase()
        adapter.available = lambda: (_ for _ in ()).throw(RuntimeError("x"))
        result = run_gated(StoreExplosivo(), adapter, self.request())
        self.assertEqual(result.status, ExecutionStatus.BLOCKED_POLICY)

    def test_preflight_malformado_bloqueia_sem_store(self):
        adapter = AdapterBase()
        adapter.preflight = lambda request: "ok"
        result = run_gated(StoreExplosivo(), adapter, self.request())
        self.assertEqual(result.status, ExecutionStatus.BLOCKED_POLICY)

    def test_execute_explosivo_vira_failed_com_evidencia(self):
        adapter = AdapterBase()
        adapter.execute = lambda request: (_ for _ in ()).throw(
            RuntimeError("boom"))
        result = run_gated(StoreExplosivo(), adapter, self.request())
        self.assertEqual(result.status, ExecutionStatus.FAILED)
        self.assertEqual(result.evidence.executor, "fake")

    def test_execute_resultado_de_outro_executor_recusado(self):
        adapter = AdapterBase()  # evidência do mock tem executor=mock
        result = run_gated(StoreExplosivo(), adapter, self.request())
        self.assertEqual(result.status, ExecutionStatus.FAILED)


if __name__ == "__main__":
    unittest.main()
