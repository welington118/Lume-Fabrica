"""Achado 2 da auditoria 14:14: instrução x guardas = aviso, não bloqueio.

Mock-only: nenhum binário real, sem rede. O aviso não bloqueia, não
concede permissão nem libera comando perigoso (sem válvula geral).
"""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

from lume_fabrica.executors import (
    ExecutionRequest, ExecutionStatus, MockExecutor, run_gated)
from lume_fabrica.models import Project
from lume_fabrica.security import (
    PolicyError, assert_command_safe, instruction_command_warnings)
from lume_fabrica.store import Store


class WarningsTest(unittest.TestCase):
    def test_instrucao_comum_sem_aviso(self):
        self.assertEqual(
            instruction_command_warnings("corrigir o parser e rodar testes"),
            ())
        self.assertEqual(instruction_command_warnings(""), ())
        self.assertEqual(instruction_command_warnings(None), ())

    def test_mencao_push_main_avisa_sem_bloquear(self):
        warnings = instruction_command_warnings(
            "rode git push origin main quando terminar")
        self.assertIn("publicacao-merge-secret-workflow", warnings)
        # Aviso não é bloqueio: a função retorna, não levanta.
        self.assertIsInstance(warnings, tuple)

    def test_destino_implicito_avisa(self):
        warnings = instruction_command_warnings("depois git push")
        self.assertIn("destino-implicito-ou-protegido", warnings)

    def test_destrutivo_avisa(self):
        warnings = instruction_command_warnings("apague com rm -rf build/")
        self.assertIn("comando-destrutivo", warnings)

    def test_aviso_nunca_ecoa_instrucao_nem_segredo(self):
        warnings = instruction_command_warnings(
            "rode git push origin main com token=placeholder")
        self.assertTrue(warnings)
        for warning in warnings:
            self.assertNotIn("placeholder", warning)
            self.assertNotIn("git push", warning)

    def test_guarda_de_comando_continua_bloqueando(self):
        # O aviso na instrução não afrouxa o guarda de comando real.
        with self.assertRaises(PolicyError):
            assert_command_safe("git push origin main")


class RunGatedWarningsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = Store(self.root / "fabrica.db")
        self.store.add_project(Project(
            id="p", name="P", repository="welington118/Lume-Fabrica",
            authorized_branch="dev", local_path=str(self.root)))
        self.task_id = self.store.create_task(
            project_id="p", agent_id="kotlin-java", title="Implementar",
            kind="implement", max_attempts=2)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def request(self, instruction):
        return ExecutionRequest(
            task_id=self.task_id, instruction=instruction,
            workdir=str(self.root),
            current_branch="dev/fabrica-local",
            target_branch="dev/fabrica-local")

    def test_aviso_no_payload_e_na_evidencia_sem_conceder_permissao(self):
        request = self.request("corrigir X e rodar git push origin main")
        self.assertIn("publicacao-merge-secret-workflow",
                      request.approval_payload()["instruction_warnings"])
        # Sem aprovação humana, continua esperando: aviso não autoriza.
        result = run_gated(self.store, MockExecutor(), request)
        self.assertEqual(result.status, ExecutionStatus.WAITING_APPROVAL)
        self.assertIn("publicacao-merge-secret-workflow",
                      result.evidence.instruction_warnings)
        self.assertIn("publicacao-merge-secret-workflow",
                      result.to_dict()["evidence"]["instruction_warnings"])

    def test_sem_aviso_evidencia_limpa(self):
        request = self.request("corrigir X")
        self.assertEqual(request.approval_payload()["instruction_warnings"],
                         [])
        result = run_gated(self.store, MockExecutor(), request)
        self.assertEqual(result.evidence.instruction_warnings, ())


if __name__ == "__main__":
    unittest.main()
