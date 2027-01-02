"""Contrato dashboard/status (sonda 2026-12-30 23:29, só fictício)."""
import json, sqlite3, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from lume_fabrica.dashboard import render_dashboard
from lume_fabrica.models import Project
from lume_fabrica.store import Store
FAKE = "Bearer " + "A" * 30

class DashboardStatusTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dbpath = Path(self.tmp.name) / "x.db"
        self.store = Store(self.dbpath); self.store.seed_agents()
        self.store.add_project(Project("proj", "Projeto", "dono/repo",
            "dev/isolada", test_command=f"run api_key={FAKE}"))
    def tearDown(self):
        self.store.close(); self.tmp.cleanup()

    def test_titulo_aprovacoes_nao_diz_pendentes(self):
        st = self.store.status()
        st["approvals_by_status"] = {"pending": 1, "consumed": 3}
        html = render_dashboard(st)
        self.assertIn("Aprovações (por status)", html)
        self.assertNotIn("Aprovações pendentes", html)

    def test_truncamento_explicito_com_total(self):
        for i in range(25):
            self.store.log(None, f"evento {i}")
            self.store.db.execute(
                "INSERT INTO reports(project_id,title,body,created_at) "
                "VALUES('proj',?,'c',datetime('now'))", (f"rel {i}",))
        self.store.db.commit()
        st = self.store.status()
        self.assertEqual((len(st["recent_events"]), st["recent_events_total"]), (20, 25))
        self.assertEqual((len(st["reports"]), st["reports_total"]), (20, 25))
        self.assertEqual(render_dashboard(st).count("mostrando 20 de 25"), 2)

    def test_snapshot_unico_sob_escrita_concorrente(self):
        done = {"v": False}
        def trace(sql):
            if not done["v"] and "GROUP BY status" in sql and "tasks" in sql:
                done["v"] = True
                other = sqlite3.connect(self.dbpath, timeout=5)
                other.execute("INSERT INTO projects(id,name,repository,"
                    "authorized_branch,local_path,test_command,build_command) "
                    "VALUES('novo','Novo','dono/novo','dev/x','','','')")
                other.execute("INSERT INTO reports(project_id,title,body,"
                    "created_at) VALUES('novo','rel','c',datetime('now'))")
                other.commit(); other.close()
        self.store.db.set_trace_callback(trace)
        try:
            st = self.store.status()
        finally:
            self.store.db.set_trace_callback(None)
        self.assertTrue(done["v"])
        projs = {p["id"] for p in st["projects"]}
        self.assertTrue(all(r["project_id"] in projs for r in st["reports"]))
        self.assertFalse(self.store.db.in_transaction)

    def test_projeto_redigido_e_teto_agentes(self):
        for i in range(150):
            self.store.db.execute(
                "INSERT INTO agents(id,name,responsibility) VALUES(?,?,?)",
                (f"a{i}", f"Agente {i}", "x" * 2000))
        self.store.db.commit()
        st = self.store.status()
        self.assertNotIn(FAKE, json.dumps(st))
        self.assertEqual(len(st["agents"]), 100)
        self.assertGreaterEqual(st["agents_total"], 162)

    def test_dashboard_direto_colisao_e_id(self):
        base = {"projects": [], "agents": [], "recent_events": [],
                "reports": [], "approvals_by_status": {},
                "tasks_by_status": {FAKE: 7, "Bearer " + "B" * 30: 9}}
        self.assertIn("16", render_dashboard(base))  # soma, não sobrescreve
        for reports in ([{"id": -5, "title": "t"}],
                        [{"id": 1, "title": "t"}, {"id": 1, "title": "u"}]):
            with self.assertRaises(ValueError):
                render_dashboard({**base, "reports": reports,
                                  "tasks_by_status": {}})
        with self.assertRaises(ValueError):  # total menor que a lista
            render_dashboard({**base, "tasks_by_status": {},
                "recent_events": [{"level": "i", "message": "m"}],
                "recent_events_total": 0})

if __name__ == "__main__":
    unittest.main()
