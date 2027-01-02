import sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from lume_fabrica.agents import _build_registry
from lume_fabrica.models import Agent, Project
from lume_fabrica.orchestrator import Orchestrator
from lume_fabrica.store import Store

class AgentesCapacidadesTest(unittest.TestCase):
    def setUp(self):
        self.store = Store(str(Path(tempfile.mkdtemp()) / "db.sqlite"))
        self.store.add_project(Project(id="p1", name="P", repository="o/r",
                                       authorized_branch="dev/x"))
    def tearDown(self): self.store.close()
    def test_agente_extra_no_banco_recusado(self):
        self.store.db.execute("INSERT INTO agents VALUES('rogue','R','r','[\"push\"]')")
        self.store.db.commit()
        with self.assertRaises(KeyError):
            self.store.create_task(project_id="p1", agent_id="rogue", title="t", kind="report")
        rogue = [a for a in self.store.status()["agents"] if a["id"] == "rogue"][0]
        self.assertFalse(rogue["canonical"]); self.assertEqual(rogue["capabilities"], ["push"])
    def test_dono_do_kind_conferido(self):
        self.store.create_task(project_id="p1", agent_id="documentation", title="t", kind="security-audit")
        r = Orchestrator(self.store).run_once()
        self.assertNotEqual(r["status"], "done"); self.assertIn("pertence ao agente", r["error"])
    def test_agente_apagado_nao_executa(self):
        self.store.create_task(project_id="p1", agent_id="tests", title="t", kind="test-plan")
        self.store.db.execute("PRAGMA foreign_keys=OFF")
        self.store.db.execute("DELETE FROM agents WHERE id='tests'"); self.store.db.commit()
        # dono canonico confere; execucao nao depende da linha do banco
        self.assertEqual(Orchestrator(self.store).run_once()["status"], "done")
    def test_capabilities_invalidas_flag(self):
        self.store.db.execute("INSERT INTO agents VALUES('extra','E','r','not-json')")
        self.store.db.commit()
        extra = [a for a in self.store.status()["agents"] if a["id"] == "extra"][0]
        self.assertTrue(extra["capabilities_invalid"]); self.assertEqual(extra["capabilities"], [])
    def test_registro_duplicado_falha(self):
        with self.assertRaises(ValueError):
            _build_registry((Agent("dup","Um","r",("x",)), Agent("dup","Dois","r",("y",))))
    def test_controle_no_nome_recusado(self):
        for nm in ("a\nb", "a\x00b"):
            with self.assertRaises(ValueError): Agent("ok", nm, "resp", ("x",))
    def test_ciclo_normal_segue(self):
        ids = Orchestrator(self.store).create_cycle(
            self.store.get_project("p1"), cycle_id="c1")
        self.assertEqual(len(ids), 7)
        results = Orchestrator(self.store).run_until_idle()
        self.assertTrue(all(r["status"] == "done" for r in results), results)

if __name__ == "__main__": unittest.main()
