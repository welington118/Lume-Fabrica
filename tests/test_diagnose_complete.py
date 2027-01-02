"""Diagnose/status/dashboard x complete (sonda 2026-12-31, só fictício):
incompleto/antigo/adulterado nunca exibido como limpo/concluído verde."""
import json, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from lume_fabrica.dashboard import render_dashboard
from lume_fabrica.models import Project
from lume_fabrica.orchestrator import Orchestrator
from lume_fabrica.store import Store

FAKE = "api_key=" + "Z" * 24


def analysis(complete=True, reasons=(), **over):
    base = {"complete": complete, "incomplete_reasons": list(reasons),
            "root_symlink": False, "exists": True, "path": "p",
            "files": 1, "extensions": {}, "extensions_truncated": False,
            "extensions_total": 0, "android_markers": [],
            "android_markers_truncated": False, "is_android": False,
            "truncated": False, "symlinks_skipped": 0,
            "symlinks_skipped_outside": 0, "ignored_entries": 0,
            "scan_errors": 0}
    base.update(over)
    return base


class DiagnoseCompleteTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.tmp.name) / "x.db")
        self.store.seed_agents()
        self.store.add_project(Project("proj", "Projeto", "dono/repo",
                                       "dev/x"))

    def tearDown(self):
        self.store.close(); self.tmp.cleanup()

    def insert_done(self, kind, result):
        agent = {"security-audit": "security", "diagnose": "diagnostics",
                 "analyze": "architecture"}[kind]
        raw = result if isinstance(result, str) else json.dumps(result)
        self.store.db.execute(
            "INSERT INTO tasks(project_id,agent_id,title,kind,status,"
            "result,created_at,updated_at) VALUES('proj',?,'t',?,'done',"
            "?,datetime('now'),datetime('now'))", (agent, kind, raw))
        self.store.db.commit()

    def summary(self, kind):
        return self.store.status()["task_completeness"][kind]

    def test_diagnose_topo_espelha_analysis(self):
        root = Path(self.tmp.name) / "alvo"
        (root / "build").mkdir(parents=True)
        (root / "a.txt").write_text("ok", encoding="utf-8")
        self.store.db.execute(
            "UPDATE projects SET local_path=? WHERE id='proj'",
            (str(root),))
        self.store.db.commit()
        orch = Orchestrator(self.store)
        orch.create_cycle(self.store.get_project("proj"), cycle_id="c1")
        orch.run_once()
        diag = orch.run_once()["result"]
        self.assertIs(diag["complete"], False)
        self.assertEqual(diag["incomplete_reasons"], ["ignored-entries"])
        self.assertEqual(diag["complete"], diag["analysis"]["complete"])
        self.assertEqual(self.summary("diagnose")["incomplete"], 1)
        html = render_dashboard(self.store.status())
        self.assertIn("diagnose: concluídas 1", html)
        self.assertIn("não conta como limpa", html)

    def test_sem_checkout_analyze_e_diagnose_incompletos(self):
        orch = Orchestrator(self.store)
        orch.create_cycle(self.store.get_project("proj"), cycle_id="c2")
        ana = orch.run_once()["result"]
        diag = orch.run_once()["result"]
        for result in (ana, diag):
            self.assertIs(result["complete"], False)
            self.assertEqual(result["incomplete_reasons"],
                             ["not-analyzed"])
        self.assertEqual(self.summary("analyze")["incomplete"], 1)
        self.assertEqual(self.summary("diagnose")["incomplete"], 1)

    def test_antigo_sem_complete_e_incomplete_nao_limpo(self):
        self.insert_done("security-audit",
                         {"scanned": True, "secret_findings": [],
                          "finding_count": 0})
        s = self.summary("security-audit")
        self.assertEqual((s["done"], s["complete"], s["incomplete"]),
                         (1, 0, 1))
        self.assertEqual(s["incomplete_reasons"],
                         {"complete-missing": 1})

    def test_adulterados_sao_invalid_sem_vazar(self):
        cases = [
            {"scanned": True, "complete": True, "incomplete_reasons": [],
             "analysis": analysis(),
             "secret_findings": [{"path": ".", "kind": "scan-truncated"}],
             "finding_count": 1},
            {"scanned": True, "complete": "true",
             "incomplete_reasons": [], "analysis": analysis(),
             "secret_findings": [], "finding_count": 0},
            {"scanned": False, "complete": True,
             "incomplete_reasons": [], "secret_findings": [],
             "finding_count": 0},
            {"scanned": True, "complete": False,
             "incomplete_reasons": [FAKE], "analysis": analysis(),
             "secret_findings": [], "finding_count": 0},
            "{quebrado " + FAKE,
        ]
        for result in cases:
            self.insert_done("security-audit", result)
        s = self.summary("security-audit")
        self.assertEqual((s["done"], s["complete"], s["invalid"]),
                         (len(cases), 0, len(cases)))
        blob = json.dumps(self.store.status()) + render_dashboard(
            self.store.status())
        self.assertNotIn("Z" * 24, blob)

    def test_diagnose_divergente_e_analyze_contadores_invalid(self):
        self.insert_done("diagnose", {
            "complete": True, "incomplete_reasons": [],
            "analysis": analysis(False, ["ignored-entries"],
                                 ignored_entries=1), "findings": []})
        self.insert_done("analyze", analysis(ignored_entries=2))
        self.assertEqual(self.summary("diagnose")["invalid"], 1)
        self.assertEqual(self.summary("analyze")["invalid"], 1)

    def test_validos_contam_e_somam(self):
        self.insert_done("security-audit", {
            "scanned": True, "complete": True, "incomplete_reasons": [],
            "analysis": analysis(),
            "secret_findings": [{"path": "a.txt",
                                 "kind": "generic-secret-assignment"}],
            "finding_count": 1})  # complete != limpo
        self.insert_done("security-audit", {
            "scanned": False, "complete": False,
            "incomplete_reasons": ["not-scanned"],
            "secret_findings": [], "finding_count": 0})
        s = self.summary("security-audit")
        self.assertEqual((s["done"], s["complete"], s["incomplete"],
                          s["invalid"]), (2, 1, 1, 0))
        self.assertEqual(s["incomplete_reasons"], {"not-scanned": 1})

    def test_dashboard_status_antigo_desconhecida(self):
        st = self.store.status()
        del st["task_completeness"]
        html = render_dashboard(st)
        self.assertIn("desconhecida", html)
        self.assertIn("não conta como limpa", html)

    def test_dashboard_resumo_adulterado_falha_fechado(self):
        st = self.store.status()
        st["task_completeness"] = {"diagnose": {
            "done": 1, "complete": 0, "incomplete": 1, "invalid": 0,
            "incomplete_reasons": {FAKE: 1}}}
        with self.assertRaises(ValueError) as ctx:
            render_dashboard(st)
        self.assertNotIn("Z" * 24, str(ctx.exception))
        st["task_completeness"] = {"diagnose": {
            "done": 2, "complete": 1, "incomplete": 0, "invalid": 0,
            "incomplete_reasons": {}}}
        with self.assertRaises(ValueError):
            render_dashboard(st)


if __name__ == "__main__":
    unittest.main()
