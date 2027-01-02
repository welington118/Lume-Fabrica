"""Regressão 2026-12-31 08:29: validação do plano simulado.

Plano malformado é recusa registrada (nunca exceção crua antes do
gate), conflito interno/profundidade além da evidência/hardlink são
recusados antes de aplicar, evidência é limitada/redigida e plano
legítimo (inclusive o hash canônico histórico) é preservado.
Só valores fictícios; segredo falso por concatenação.
"""
import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica import simulated_operation  # noqa: E402
from lume_fabrica.android_mock_pipeline import (  # noqa: E402
    AndroidMockExecutionRequest, AndroidMockPipelineExecutor,
    AndroidMockPipelineSpec, _validate_spec)
from lume_fabrica.executors import ExecutionStatus  # noqa: E402
from lume_fabrica.simulated_operation import (  # noqa: E402
    SimulatedExecutionRequest, SimulatedFileOperation,
    SimulatedWorkspaceExecutor, _validate_plan, plan_sha256)
from lume_fabrica.workspace_evidence import WorkspaceLimits  # noqa: E402

Op = SimulatedFileOperation
FAKE_TOKEN = "ghp_" + "F" * 36


class ValidacaoPlano0829Test(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        base = Path(self._tmp.name)
        self.work = base / "copia"
        self.work.mkdir()
        (self.work / "fica.txt").write_text("fica\n")
        self.outside = base / "fora.txt"
        self.outside.write_text("fora\n")
        os.link(self.outside, self.work / "hardlink.txt")

    def tearDown(self):
        self._tmp.cleanup()

    def _execute(self, plan, limits=None):
        executor = SimulatedWorkspaceExecutor(plan, limits)
        request = SimulatedExecutionRequest(
            task_id=1, instruction="regressão", workdir=str(self.work),
            operations=plan)
        return executor, executor.execute(request)

    def test_plano_malformado_hash_e_recusa_sem_excecao_crua(self):
        plans = [None, 42, "write a.txt", [Op("write", "a.txt", "x")],
                 ({"kind": "write", "path": "a.txt"},), (None,),
                 (Op("write", b"a.txt", "x"),),
                 (Op(b"write", "a.txt", "x"),),
                 (Op("write", "a.txt", "x\ud800y"),),
                 (Op("write", "a\ud800.txt", "x"),)]
        for plan in plans:
            with self.subTest(plan=type(plan).__name__):
                self.assertEqual(len(plan_sha256(plan)), 64)
                payload = SimulatedExecutionRequest(
                    task_id=1, instruction="regressão",
                    workdir=str(self.work),
                    operations=plan).approval_payload()
                self.assertIn("simulated_plan_sha256", payload)
                self.assertTrue(_validate_plan(plan, self.work))
        # Hash distingue tipo/valor malformado do equivalente legítimo.
        self.assertNotEqual(plan_sha256((Op("write", b"a.txt", "x"),)),
                            plan_sha256((Op("write", "a.txt", "x"),)))
        self.assertNotEqual(
            plan_sha256(({"kind": "write", "path": "a.txt"},)),
            plan_sha256(({"kind": "write", "path": "b.txt"},)))
        executor, result = self._execute((Op("write", b"a.txt", "x"),))
        self.assertEqual(result.status, ExecutionStatus.BLOCKED_POLICY)
        self.assertTrue(executor.refused)
        self.assertEqual((self.work / "fica.txt").read_text(), "fica\n")

    def test_recusas_antes_de_aplicar_sem_mutacao(self):
        plans = [
            (Op("write", "x" * 300 + ".txt", "x"),),          # componente
            (Op("write", "/".join(["d"] * 33 + ["f.txt"]), "x"),),  # fundo
            (Op("write", "pasta/novo.txt", "x"),
             Op("write", "pasta", "y")),                     # conflito
            (Op("write", "a", "x"), Op("write", "a/b.txt", "y")),
            (Op("write", "hardlink.txt", "novo\n"),),         # hardlink
            (Op("write", "id_rsa", "x"),),                    # sensível
            (Op("write", "a\x7fb.txt", "x"),),                # DEL
        ]
        for plan in plans:
            with self.subTest(path=plan[0].path[:30]):
                self.assertTrue(_validate_plan(plan, self.work))
                _, result = self._execute(plan)
                self.assertEqual(result.status,
                                 ExecutionStatus.BLOCKED_POLICY)
        self.assertEqual(self.outside.read_text(), "fora\n")
        self.assertFalse((self.work / "pasta").exists())
        self.assertFalse((self.work / "a").exists())
        # A chave pública não é segredo: plano legítimo preservado.
        self.assertEqual(
            _validate_plan((Op("write", "id_rsa.pub", "x"),), self.work), [])

    def test_evidencia_limitada_e_redigida(self):
        refused = _validate_plan(
            (Op("k" * 100000, "p" * 100000, "x"),), self.work)
        self.assertTrue(refused)
        for item in refused:
            self.assertLessEqual(len(item.reason), 300)
            self.assertLessEqual(len(str(item.operation)), 700)
        refused = _validate_plan((Op(FAKE_TOKEN, "a.txt", "x"),), self.work)
        dumped = json.dumps([r.to_dict() for r in refused])
        self.assertNotIn(FAKE_TOKEN, dumped)

    def test_limites_da_evidencia_na_validacao(self):
        _, result = self._execute(
            (Op("write", "oculto/x.txt", "x"),),
            WorkspaceLimits(extra_ignore_dirs=("oculto",)))
        self.assertEqual(result.status, ExecutionStatus.BLOCKED_POLICY)
        self.assertFalse((self.work / "oculto").exists())
        _, result = self._execute(
            (Op("write", "a/b/c/d/e/f.txt", "x"),),
            WorkspaceLimits(max_depth=4))
        self.assertEqual(result.status, ExecutionStatus.BLOCKED_POLICY)

    def test_legitimo_e_hash_canonico_preservados(self):
        plan = (Op("write", "novo.txt", "x\n"), Op("delete", "fica.txt"))
        canonical = json.dumps(
            [{"kind": "write", "path": "novo.txt",
              "content_sha256": hashlib.sha256(b"x\n").hexdigest()},
             {"kind": "delete", "path": "fica.txt",
              "content_sha256": hashlib.sha256(b"").hexdigest()}],
            sort_keys=True, ensure_ascii=False)
        self.assertEqual(plan_sha256(plan),
                         hashlib.sha256(canonical.encode()).hexdigest())
        _, result = self._execute(plan)
        self.assertEqual(result.status, ExecutionStatus.SUCCESS)
        self.assertEqual((self.work / "novo.txt").read_text(), "x\n")
        self.assertFalse((self.work / "fica.txt").exists())

    def test_rollback_falha_de_es_injetada_sem_metade(self):
        real_open = os.open

        def flaky_open(path, flags, mode=0o777, *, dir_fd=None):
            if str(path).endswith("segundo.txt"):
                raise OSError("falha de E/S fictícia")
            return real_open(path, flags, mode, dir_fd=dir_fd)

        plan = (Op("write", "primeiro.txt", "criado\n"),
                Op("write", "segundo.txt", "x\n"))
        with mock.patch.object(simulated_operation.os, "open", flaky_open):
            executor, result = self._execute(plan)
        self.assertEqual(result.status, ExecutionStatus.FAILED)
        self.assertFalse((self.work / "primeiro.txt").exists())
        self.assertFalse((self.work / "segundo.txt").exists())
        self.assertIn("rollback", executor.refused[0].reason)

    def test_android_colisao_normalizada_e_operations_none(self):
        artifact = "artefatos-simulados/app-ficticio-debug-SIMULADO.txt"
        for path in ("./" + artifact,
                     "artefatos-simulados//app-ficticio-debug-SIMULADO.txt",
                     "artefatos-simulados"):
            spec = AndroidMockPipelineSpec(
                operations=(Op("write", path, "x"),))
            self.assertTrue(_validate_spec(spec, self.work), path)
        spec = AndroidMockPipelineSpec(operations=None)
        self.assertEqual(len(spec.sha256()), 64)
        executor = AndroidMockPipelineExecutor(spec)
        result = executor.execute(AndroidMockExecutionRequest(
            task_id=1, instruction="regressão", workdir=str(self.work),
            spec=spec))
        self.assertEqual(result.status, ExecutionStatus.BLOCKED_POLICY)
        self.assertEqual((self.work / "fica.txt").read_text(), "fica\n")


if __name__ == "__main__":
    unittest.main()
