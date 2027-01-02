"""Auditoria do orquestrador (fila 2026-12-21 22:41, custo 0, só local).

Antes: security-audit sem checkout reportava finding_count=0 (parecia
auditoria limpa sem ter varrido), comando/nome com segredo fictício saía
cru no resultado da tarefa e no título do relatório, create_cycle com
espaços nas pontas quebrava com KeyError depois de inserir o projeto, e
max_files inválido truncava em silêncio ou vazava TypeError cru.
Só valores fictícios.
"""
import json
import tempfile
import unittest
from pathlib import Path

from lume_fabrica.models import Project
from lume_fabrica.orchestrator import Orchestrator, analyze_project_path
from lume_fabrica.store import Store

FAKE = "ghp_" + "B" * 36


def _project(**over):
    base = dict(id="p1", name="Projeto", repository="owner/repo",
                authorized_branch="dev")
    base.update(over)
    return Project(**base)


class OrchestratorHardeningTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = Store(Path(self.tmp.name) / "fabrica.db")
        self.addCleanup(self.store.close)
        self.orch = Orchestrator(self.store)

    def _run_cycle(self, project, cycle_id="c1"):
        self.orch.create_cycle(project, cycle_id=cycle_id)
        return self.orch.run_until_idle()

    def test_security_audit_sem_checkout_nao_finge_limpo(self):
        for label, local in (("sem-local", ""), ("inexistente", "/tmp/nao-existe-xyz")):
            with self.subTest(label):
                store = Store(Path(self.tmp.name) / f"{label}.db")
                orch = Orchestrator(store)
                orch.create_cycle(_project(local_path=local), cycle_id="c1")
                results = orch.run_until_idle()
                audit = results[3]["result"]  # 4ª tarefa: security-audit
                self.assertIs(audit["scanned"], False)
                self.assertEqual(audit["finding_count"], 0)
                self.assertIn("não executada", audit["note"])
                store.close()

    def test_security_audit_com_checkout_varre(self):
        root = Path(self.tmp.name) / "proj"
        root.mkdir()
        (root / "app.py").write_text("print('oi')\n", encoding="utf-8")
        results = self._run_cycle(_project(local_path=str(root)))
        audit = results[3]["result"]
        self.assertIs(audit["scanned"], True)
        self.assertEqual(audit["finding_count"], 0)

    def test_comandos_e_titulo_redigidos_no_resultado(self):
        results = self._run_cycle(_project(
            name=f"Nome {FAKE}",
            test_command=f"run --token {FAKE}",
            build_command=f"build {FAKE}"))
        self.assertNotIn(FAKE, json.dumps(results))
        self.assertNotIn(FAKE, json.dumps(self.store.status()["reports"]))
        titles = [r[0] for r in self.store.db.execute("SELECT title FROM reports")]
        self.assertTrue(titles and all(FAKE not in t for t in titles))

    def test_create_cycle_normaliza_espacos(self):
        project = _project(id=" p1 ", name=" Projeto ",
                           repository=" owner/repo ", authorized_branch=" dev ")
        ids = self.orch.create_cycle(project, cycle_id=" c1 ")
        self.assertEqual(len(ids), 7)
        # Idempotente também com a grafia normalizada.
        self.assertEqual(
            self.orch.create_cycle(_project(), cycle_id="c1"), ids)
        payload = self.store.get_task(ids[0]).payload
        self.assertEqual(payload, {"repository": "owner/repo", "branch": "dev"})

    def test_analyze_max_files_invalido(self):
        root = Path(self.tmp.name)
        for bad in (0, -1, True, 1.5, "3", 1_000_001):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    analyze_project_path(root, max_files=bad)
        with self.assertRaises(ValueError):
            analyze_project_path("  ")

    def test_analyze_marcadores_com_teto_explicito(self):
        root = Path(self.tmp.name) / "mono"
        for i in range(105):
            module = root / f"mod{i:03d}"
            module.mkdir(parents=True)
            (module / "build.gradle").write_text("// fictício\n", encoding="utf-8")
        analysis = analyze_project_path(root)
        self.assertEqual(len(analysis["android_markers"]), 100)
        self.assertIs(analysis["android_markers_truncated"], True)
        self.assertIs(analysis["is_android"], True)


if __name__ == "__main__":
    unittest.main()
