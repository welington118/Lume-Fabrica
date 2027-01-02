"""Pipeline Android MOCK com evidência (sem comando/rede/SDK).

Só valores fictícios; segredo falso montado por concatenação p/ o
auto-audit da cópia não marcar o próprio teste.
"""
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.android_mock_pipeline import (  # noqa: E402
    STAGES, AndroidMockPipelineSession, AndroidMockPipelineSpec,
    run_android_mock_pipeline)
from lume_fabrica.executors import ExecutionStatus  # noqa: E402
from lume_fabrica.models import Project  # noqa: E402
from lume_fabrica.simulated_operation import SimulatedFileOperation  # noqa: E402
from lume_fabrica.store import Store  # noqa: E402

FAKE_TOKEN = "Bearer " + "ficticio" + "x" * 24


def _write(root: Path, relative: str, content: str) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    return path


class PipelineAndroidMockTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        base = Path(self._tmp.name)
        self.origin = base / "projeto"
        self.origin.mkdir()
        _write(self.origin, "app/build.gradle.kts", "// ficticio\n")
        _write(self.origin, "apagar.txt", "sai\n")
        self.store = Store(base / "fabrica.db")
        self.store.add_project(Project(
            id="p", name="P", repository="ficticio/p",
            authorized_branch="dev/isolada", local_path=str(self.origin)))
        self._task_seq = 0

    def tearDown(self):
        self.store.close()
        self._tmp.cleanup()

    def _task(self) -> int:
        self._task_seq += 1
        return self.store.create_task(
            project_id="p", agent_id="kotlin-java",
            title=f"Pipeline mock {self._task_seq}", kind="implement")

    def _spec(self, **kwargs) -> AndroidMockPipelineSpec:
        kwargs.setdefault("operations", (
            SimulatedFileOperation(
                "write", "app/src/main/AndroidManifest.xml",
                '<manifest package="br.ficticio.app"/>\n'),
            SimulatedFileOperation("delete", "apagar.txt"),
        ))
        return AndroidMockPipelineSpec(**kwargs)

    def _run(self, spec):
        return run_android_mock_pipeline(
            self.store, self.origin, task_id=self._task(),
            instruction="pipeline Android mock fictício", spec=spec)

    def test_sucesso_etapas_artefato_rotulado_e_origem_intacta(self):
        spec = self._spec()
        with AndroidMockPipelineSession(
                self.origin, task_id=self._task(),
                instruction="pipeline fictício", spec=spec) as session:
            waiting = session.run(self.store)
            self.assertIs(waiting.status, ExecutionStatus.WAITING_APPROVAL)
            self.assertFalse(
                (Path(session.copy_path) / spec.artifact_path).exists())
            pending = [a for a in self.store.list_approvals()
                       if a.status.value == "pending"]
            self.store.decide_approval(
                pending[-1].id, "approve", decided_by="simulacao-local",
                reason="teste")
            done = session.run(self.store)
            self.assertIs(done.status, ExecutionStatus.SUCCESS)
            report = session.report(approval_simulated=True)
            artifact_file = Path(session.copy_path) / spec.artifact_path
            content = artifact_file.read_bytes()
            self.assertIn(b"SIMULADO", content)
            self.assertIn(b"NAO E APK", content)
            self.assertEqual(report.artifact["sha256"],
                             hashlib.sha256(content).hexdigest())
            self.assertEqual(report.artifact["bytes"], len(content))
            # Aprovação de uso único: rodar de novo volta a esperar.
            again = session.run(self.store)
            self.assertIs(again.status, ExecutionStatus.WAITING_APPROVAL)
        data = report.to_dict()
        json.dumps(data)  # evidência é JSON válido
        self.assertEqual([e["etapa"] for e in data["etapas"]], list(STAGES))
        self.assertTrue(all(e["status"] == "ok" for e in data["etapas"]))
        self.assertFalse(data["android_compilado"])
        self.assertFalse(data["apk_real"])
        self.assertFalse(data["gradle_executado"])
        self.assertFalse(data["artefato"]["eh_apk"])
        self.assertTrue(data["artefato"]["path"].endswith("-SIMULADO.txt"))
        self.assertTrue(report.origin_unchanged_verified)
        self.assertTrue((self.origin / "apagar.txt").exists())
        self.assertFalse((self.origin / "artefatos-simulados").exists())
        created = [item["path"]
                   for item in data["diff_copia"]["created"]["items"]]
        self.assertIn(spec.artifact_path, created)

    def test_falha_simulada_compilar_rollback_verificado(self):
        report = self._run(self._spec(fail_at="compilar_simulado"))
        data = report.to_dict()
        self.assertEqual(report.status, "failed")
        self.assertIsNone(report.artifact)
        self.assertEqual(report.applied, ())
        self.assertTrue(data["rollback"]["aplicado"])
        self.assertTrue(data["rollback"]["verificado"])
        statuses = {e["etapa"]: e["status"] for e in data["etapas"]}
        self.assertEqual(statuses["aplicar_plano"], "ok")
        self.assertEqual(statuses["compilar_simulado"], "falhou")
        self.assertEqual(statuses["coletar_log"], "nao_executado")
        self.assertEqual(data["diff_copia"]["created"]["count"], 0)
        self.assertEqual(data["diff_copia"]["modified"]["count"], 0)
        self.assertEqual(data["diff_copia"]["removed"]["count"], 0)
        self.assertTrue(report.origin_unchanged_verified)
        self.assertIn("FALHA SIMULADA", report.log_redacted)

    def test_falha_simulada_aplicar_e_registrar_rollback(self):
        for stage in ("preparar_workspace", "aplicar_plano",
                      "coletar_log", "registrar_resultado"):
            with self.subTest(stage=stage):
                report = self._run(self._spec(fail_at=stage))
                self.assertEqual(report.status, "failed")
                self.assertTrue(report.rollback_verified)
                self.assertIsNone(report.artifact)
                self.assertTrue(report.origin_unchanged_verified)

    def test_recusa_declarar_apk_real_e_variant_release(self):
        for spec in (self._spec(declare_real_apk=True),
                     self._spec(variant="release")):
            report = self._run(spec)
            self.assertEqual(report.status, "blocked_policy")
            self.assertEqual(report.applied, ())
            self.assertIsNone(report.artifact)
            self.assertTrue(report.refused)
            self.assertTrue(report.origin_unchanged_verified)

    def test_plano_escape_e_colisao_artefato_recusados_atomicos(self):
        escape = self._spec(operations=(
            SimulatedFileOperation("write", "ok.txt", "ok\n"),
            SimulatedFileOperation("write", "../fora.txt", "escape\n")))
        report = self._run(escape)
        self.assertEqual(report.status, "blocked_policy")
        self.assertEqual(report.applied, ())
        self.assertFalse((self.origin / "ok.txt").exists())

        spec = self._spec()
        collision = self._spec(operations=(
            SimulatedFileOperation("write", spec.artifact_path, "x\n"),))
        report = self._run(collision)
        self.assertEqual(report.status, "blocked_policy")
        self.assertTrue(any("colisão" in r.reason for r in report.refused))

    def test_artefato_preexistente_na_origem_recusado(self):
        spec = self._spec()
        _write(self.origin, spec.artifact_path, "antigo\n")
        report = self._run(spec)
        self.assertEqual(report.status, "blocked_policy")
        self.assertTrue(any("já existe" in r.reason
                            for r in report.refused))
        self.assertEqual(
            (self.origin / spec.artifact_path).read_text(), "antigo\n")

    def test_log_redigido_e_com_teto(self):
        spec = self._spec(extra_log_lines=(
            f"cabecalho {FAKE_TOKEN}", "linha comum fictícia"))
        report = self._run(spec)
        self.assertEqual(report.status, "success")
        self.assertNotIn("ficticio" + "x" * 24, report.log_redacted)
        self.assertIn("linha comum fictícia", report.log_redacted)
        self.assertIn("compilacao Android real: NAO executada",
                      report.log_redacted)

        many = self._spec(extra_log_lines=tuple(
            "y" * 500 for _ in range(20)))
        report = self._run(many)
        self.assertEqual(report.status, "success")
        self.assertTrue(report.log_truncated)
        self.assertIn("[log truncado no teto]", report.log_redacted)

    def test_spec_invalida_recusada(self):
        for spec in (self._spec(app_name="../fora"),
                     self._spec(app_name="App Maiusculo"),
                     self._spec(fail_at="publicar"),
                     self._spec(extra_log_lines=tuple("x" for _ in range(21))),
                     self._spec(operations=())):
            report = self._run(spec)
            self.assertEqual(report.status, "blocked_policy", spec)
            self.assertEqual(report.applied, ())

    def test_hash_vincula_spec_e_artefato_deterministico(self):
        base = self._spec()
        self.assertNotEqual(base.sha256(),
                            self._spec(fail_at="aplicar_plano").sha256())
        self.assertNotEqual(base.sha256(),
                            self._spec(app_name="outro-app").sha256())
        first = self._run(base)
        second = self._run(base)
        self.assertEqual(first.artifact["sha256"],
                         second.artifact["sha256"])
        self.assertEqual(first.artifact["bytes"], second.artifact["bytes"])


if __name__ == "__main__":
    unittest.main()
