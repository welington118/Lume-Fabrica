"""Operação simulada ponta a ponta em cópia isolada (sem comando/rede).

Só valores fictícios; segredo falso montado por concatenação p/ o
auto-audit da cópia não marcar o próprio teste.
"""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.executors import ExecutionStatus, run_gated  # noqa: E402
from lume_fabrica.models import Project  # noqa: E402
from lume_fabrica.simulated_operation import (  # noqa: E402
    SimulatedExecutionRequest, SimulatedFileOperation,
    SimulatedIsolatedOperation, SimulatedWorkspaceExecutor, plan_sha256,
    run_simulated_operation)
from lume_fabrica.store import Store  # noqa: E402

FAKE_TOKEN = "ghp_" + "A" * 36


def _write(root: Path, relative: str, content: str) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    return path


class OperacaoSimuladaTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        base = Path(self._tmp.name)
        self.origin = base / "projeto"
        self.origin.mkdir()
        _write(self.origin, "src/main.txt", "antes\n")
        _write(self.origin, "apagar.txt", "sai\n")
        _write(self.origin, "fica.txt", "fica\n")
        self.store = Store(base / "fabrica.db")
        self.store.add_project(Project(
            id="p", name="P", repository="ficticio/p",
            authorized_branch="dev/isolada", local_path=str(self.origin)))
        self.task_id = self.store.create_task(
            project_id="p", agent_id="kotlin-java",
            title="Operação simulada", kind="implement")

    def tearDown(self):
        self.store.close()
        self._tmp.cleanup()

    def _plan(self):
        return (
            SimulatedFileOperation("write", "src/main.txt", "depois\n"),
            SimulatedFileOperation("write", "novo/criado.txt", "novo\n"),
            SimulatedFileOperation("delete", "apagar.txt"),
        )

    def test_ponta_a_ponta_diff_completo_e_origem_intacta(self):
        report = run_simulated_operation(
            self.store, self.origin, task_id=self.task_id,
            instruction="aplicar plano fictício", operations=self._plan())
        self.assertEqual(report.status, "success")
        self.assertTrue(report.result.ok)
        self.assertEqual(report.result.evidence.cost_usd, 0.0)
        self.assertEqual(report.result.evidence.files_changed,
                         ("apagar.txt", "novo/criado.txt", "src/main.txt"))
        self.assertTrue(report.result.evidence.files_changed_known)
        diff = report.copy_diff
        self.assertEqual([c.path for c in diff.created],
                         ["novo", "novo/criado.txt"])
        self.assertEqual([c.path for c in diff.modified], ["src/main.txt"])
        self.assertEqual([c.path for c in diff.removed], ["apagar.txt"])
        self.assertFalse(diff.incomplete)
        # Origem nunca alterada — provado por snapshot, não por promessa.
        self.assertTrue(report.origin_unchanged_verified)
        self.assertEqual((self.origin / "src/main.txt").read_text(), "antes\n")
        self.assertTrue((self.origin / "apagar.txt").exists())
        self.assertFalse((self.origin / "novo").exists())
        data = report.to_dict()
        self.assertTrue(data["simulado"])
        self.assertFalse(data["autonomia_real"])
        self.assertFalse(data["rede"])
        self.assertFalse(data["comando_arbitrario_executado"])
        self.assertEqual(len(data["operacoes_aplicadas"]), 3)
        self.assertEqual(data["operacoes_recusadas"], [])
        # Conteúdo do plano não vaza p/ a evidência.
        self.assertNotIn("depois", json.dumps(data))

    def test_sem_aprovacao_nada_escreve_e_aprovacao_uso_unico(self):
        with SimulatedIsolatedOperation(
                self.origin, task_id=self.task_id,
                instruction="plano fictício",
                operations=self._plan()) as session:
            waiting = session.run(self.store)
            self.assertEqual(waiting.status,
                             ExecutionStatus.WAITING_APPROVAL)
            report = session.report()
            self.assertEqual(report.copy_diff.changed_paths, ())
            self.assertEqual(session.executor.calls, [])
            pending = self.store.list_approvals()[-1]
            self.store.decide_approval(
                pending.id, "approve", decided_by="simulacao-local",
                reason="teste")
            done = session.run(self.store)
            self.assertTrue(done.ok)
            self.assertEqual(
                (Path(session.copy_path) / "src/main.txt").read_text(),
                "depois\n")
            # Reuso da mesma aprovação: volta a waiting, não reaplica.
            reused = session.run(self.store)
            self.assertEqual(reused.status,
                             ExecutionStatus.WAITING_APPROVAL)
        self.assertEqual((self.origin / "src/main.txt").read_text(), "antes\n")

    def test_escrita_fora_da_copia_recusada_registrada_e_atomica(self):
        outside = Path(self._tmp.name) / "fora.txt"
        plan = (
            SimulatedFileOperation("write", "ok.txt", "ok\n"),
            SimulatedFileOperation("write", "../fora.txt", "escape\n"),
            SimulatedFileOperation("write", str(outside), "escape\n"),
            SimulatedFileOperation("write", ".env", "CHAVE=ficticia\n"),
            SimulatedFileOperation("write", ".git/config", "escape\n"),
        )
        report = run_simulated_operation(
            self.store, self.origin, task_id=self.task_id,
            instruction="tentar escapar", operations=plan)
        self.assertEqual(report.status, "blocked_policy")
        self.assertEqual(len(report.refused), 4)
        reasons = " ".join(r.reason for r in report.refused)
        self.assertIn("fora da cópia", reasons)
        self.assertIn("sensível", reasons)
        # Atômico: nem a operação válida foi aplicada.
        self.assertEqual(report.applied, ())
        self.assertEqual(report.copy_diff.changed_paths, ())
        self.assertFalse(outside.exists())
        self.assertTrue(report.origin_unchanged_verified)
        self.assertFalse((self.origin / "ok.txt").exists())

    def test_symlink_ancestral_e_alvo_recusados(self):
        # A cópia isolada exclui symlinks da origem; o executor também
        # recusa symlink criado dentro do workdir (defesa em profundidade).
        workdir = Path(self._tmp.name) / "copia-manual"
        workdir.mkdir()
        outside_dir = Path(self._tmp.name) / "fora-dir"
        outside_dir.mkdir()
        os.symlink(outside_dir, workdir / "atalho")
        os.symlink(outside_dir / "alvo.txt", workdir / "link.txt")
        plan = (
            SimulatedFileOperation("write", "atalho/fuga.txt", "x\n"),
            SimulatedFileOperation("write", "link.txt", "x\n"),
        )
        executor = SimulatedWorkspaceExecutor(plan)
        request = SimulatedExecutionRequest(
            task_id=self.task_id, instruction="fugir por symlink",
            workdir=str(workdir), operations=plan)
        result = executor.execute(request)
        self.assertEqual(result.status, ExecutionStatus.BLOCKED_POLICY)
        self.assertEqual(len(executor.refused), 2)
        self.assertFalse((outside_dir / "fuga.txt").exists())
        self.assertFalse((outside_dir / "alvo.txt").exists())

    def test_aprovacao_vincula_plano_exato(self):
        plan_a = (SimulatedFileOperation("write", "a.txt", "a\n"),)
        plan_b = (SimulatedFileOperation("write", "b.txt", "b\n"),)
        self.assertNotEqual(plan_sha256(plan_a), plan_sha256(plan_b))
        with SimulatedIsolatedOperation(
                self.origin, task_id=self.task_id, instruction="plano A",
                operations=plan_a) as session:
            session.run(self.store)
            pending = self.store.list_approvals()[-1]
            self.store.decide_approval(
                pending.id, "approve", decided_by="simulacao-local",
                reason="teste")
            # Trocar o plano depois de aprovado: aprovação não vale.
            swapped = SimulatedExecutionRequest(
                task_id=self.task_id, instruction="plano A",
                workdir=session.copy_path, operations=plan_b)
            result = run_gated(
                self.store, SimulatedWorkspaceExecutor(plan_b), swapped)
            # Payload difere (hash do plano): aprovação de A não autoriza
            # B, volta a aguardar decisão — e nada de B é aplicado.
            self.assertEqual(result.status,
                             ExecutionStatus.WAITING_APPROVAL)
            self.assertFalse((Path(session.copy_path) / "b.txt").exists())
            # O plano aprovado continua executável uma vez.
            self.assertTrue(session.run(self.store).ok)
            self.assertTrue((Path(session.copy_path) / "a.txt").exists())

    def test_validacao_tetos_duplicado_delete_e_alvo_pasta(self):
        plan = (
            SimulatedFileOperation("write", "dup.txt", "1\n"),
            SimulatedFileOperation("write", "dup.txt", "2\n"),
            SimulatedFileOperation("delete", "inexistente.txt"),
            SimulatedFileOperation("delete", "src"),
            SimulatedFileOperation("executar", "x.txt", "rm\n"),
            SimulatedFileOperation("write", "grande.txt", "x" * (1024 * 1024 + 1)),
        )
        report = run_simulated_operation(
            self.store, self.origin, task_id=self.task_id,
            instruction="plano inválido", operations=plan)
        self.assertEqual(report.status, "blocked_policy")
        self.assertEqual(len(report.refused), 5)
        self.assertEqual(report.copy_diff.changed_paths, ())
        self.assertTrue(report.origin_unchanged_verified)

    def test_sensivel_excluido_e_origem_nao_verificada_por_completo(self):
        _write(self.origin, ".env", "CHAVE=" + "F" * 20 + "\n")
        report = run_simulated_operation(
            self.store, self.origin, task_id=self.task_id,
            instruction="plano com sensível na origem",
            operations=(SimulatedFileOperation("write", "novo.txt", "n\n"),))
        self.assertEqual(report.status, "success")
        self.assertEqual(report.excluded_from_copy, (".env",))
        # Sensível nunca é lido/hasheado: a prova da origem fica
        # incompleta de propósito, nunca "inalterada" fingida.
        self.assertFalse(report.origin_unchanged_verified)
        self.assertTrue(report.origin_diff.incomplete)
        self.assertIn(".env",
                      [c.path for c in report.origin_diff.unverified])
        self.assertNotIn("F" * 20, json.dumps(report.to_dict()))

    def test_conflito_interno_recusado_antes_de_aplicar(self):
        # "pasta" viraria diretório na 2ª operação e a 3ª tentaria
        # escrever arquivo sobre ela: conflito conhecível na validação
        # (2026-12-31 08:29), recusado antes de aplicar qualquer uma.
        # Rollback de falha de E/S segue provado em
        # test_validacao_plano_0829 (falha injetada).
        plan = (
            SimulatedFileOperation("write", "primeiro.txt", "criado\n"),
            SimulatedFileOperation("write", "pasta/novo.txt", "x\n"),
            SimulatedFileOperation("write", "pasta", "conflito\n"),
        )
        with SimulatedIsolatedOperation(
                self.origin, task_id=self.task_id, instruction="rollback",
                operations=plan) as session:
            session.run(self.store)
            pending = self.store.list_approvals()[-1]
            self.store.decide_approval(
                pending.id, "approve", decided_by="simulacao-local",
                reason="teste")
            result = session.run(self.store)
            self.assertEqual(result.status, ExecutionStatus.BLOCKED_POLICY)
            self.assertFalse(
                (Path(session.copy_path) / "primeiro.txt").exists())
            self.assertFalse((Path(session.copy_path) / "pasta").exists())
            self.assertEqual(session.report().copy_diff.changed_paths, ())
            self.assertIn("pasta criada pelo próprio plano",
                          session.executor.refused[0].reason)

    def test_segredo_no_caminho_redigido_na_evidencia(self):
        plan = (SimulatedFileOperation(
            "write", f"nota-{FAKE_TOKEN}.txt", "conteúdo\n"),)
        report = run_simulated_operation(
            self.store, self.origin, task_id=self.task_id,
            instruction="caminho com segredo fictício", operations=plan)
        self.assertEqual(report.status, "success")
        dumped = json.dumps(report.to_dict())
        self.assertNotIn(FAKE_TOKEN, dumped)
        self.assertIn("[REDACTED]", dumped)


if __name__ == "__main__":
    unittest.main()
