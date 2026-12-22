"""Aprovação humana obrigatória p/ executor real (auditoria achado 6).

``requires_approval=False`` só vale p/ o mock. Executor real ou adapter
desconhecido (sem declarar ``requires_human_approval = False``) é
bloqueado fail-closed no ``run_gated``, sem spawn e sem tocar no store
(nenhuma aprovação pedida/consumida). Sem binário real, sem rede.
"""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

from lume_fabrica.executors import (  # noqa: E402
    AiderExecutor, CostMode, ExecutionRequest, ExecutionStatus,
    IsolationProof, MockExecutor, run_gated)


class StoreExplosivo:
    """Qualquer acesso ao store neste caminho é bug."""

    def __getattr__(self, name):
        raise AssertionError(f"store não devia ser tocado: {name}")


class AdapterDesconhecido:
    name = "desconhecido"
    cost_mode = CostMode.ZERO

    def __init__(self):
        self.calls = 0

    def available(self):
        return True

    def execute(self, request):
        self.calls += 1
        raise AssertionError("não devia executar")


class AprovacaoObrigatoriaTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def request(self, **kw):
        base = dict(current_branch="dev/x", target_branch="dev/x")
        base.update(kw)
        return ExecutionRequest(1, "corrigir", str(self.root), **base)

    def test_mock_pode_sem_aprovacao(self):
        mock = MockExecutor()
        result = run_gated(StoreExplosivo(), mock,
                           self.request(requires_approval=False))
        self.assertTrue(result.ok)
        self.assertEqual(len(mock.calls), 1)

    def test_adapter_desconhecido_bloqueado_fail_closed(self):
        adapter = AdapterDesconhecido()
        result = run_gated(StoreExplosivo(), adapter,
                           self.request(requires_approval=False))
        self.assertEqual(result.status, ExecutionStatus.BLOCKED_POLICY)
        self.assertIn("aprovação humana", result.error)
        self.assertEqual(adapter.calls, 0)

    def test_aider_sem_aprovacao_bloqueado_sem_spawn(self):
        calls = []

        def runner(argv, cwd, timeout, env=None):
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, "", "")

        aider = AiderExecutor(
            runner=runner, which=lambda _: "/fake/bin",
            changed_files=lambda _wd: (),
            isolation=IsolationProof(True, True, "sandbox-fake"),
            isolated_root=self.root)
        result = run_gated(
            StoreExplosivo(), aider,
            self.request(requires_approval=False,
                         allow_unknown_cost=True,
                         model="ollama_chat/local"))
        self.assertEqual(result.status, ExecutionStatus.BLOCKED_POLICY)
        self.assertEqual(calls, [])

    def test_declaracao_verdadeira_nao_libera(self):
        # requires_human_approval = "false" (str truthy) ou 0 não é a
        # declaração exata False: continua bloqueado.
        for valor in ("false", 0, None):
            adapter = AdapterDesconhecido()
            adapter.requires_human_approval = valor
            result = run_gated(StoreExplosivo(), adapter,
                               self.request(requires_approval=False))
            self.assertEqual(result.status,
                             ExecutionStatus.BLOCKED_POLICY, valor)
            self.assertEqual(adapter.calls, 0)


if __name__ == "__main__":
    unittest.main()
