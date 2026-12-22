"""Branch autorizada nunca protegida; registro de agentes íntegro."""
import sys, tempfile, unittest
from dataclasses import replace
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parents[1] / "src"))
from lume_fabrica.agents import AGENTS, AGENTS_BY_ID
from lume_fabrica.models import Agent, Project
from lume_fabrica.orchestrator import CYCLE
from lume_fabrica.store import Store

BASE = Project(id="p1", name="P", repository="o/r", authorized_branch="dev/x")

class BranchAutorizadaTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.store = Store(Path(self.tmp.name)/"f.db")
    def tearDown(self):
        self.store.close(); self.tmp.cleanup()
    def test_protegidas_e_disfarces_recusadas(self):
        for branch in ("main","MAIN"," Main ","master","PLAY","play",
                       "refs/heads/main","refs/remotes/origin/PLAY","origin/main","upstream/master"):
            with self.assertRaises(ValueError, msg=branch):
                self.store.add_project(replace(BASE, authorized_branch=branch))
        self.assertEqual(self.store.list_projects(), [])
    def test_dev_e_nomes_parecidos_aceitos(self):
        for i, branch in enumerate(("dev/x","feature/main","dev/play-2","main-foo")):
            self.store.add_project(replace(BASE, id=f"p{i}", authorized_branch=branch))
        self.assertEqual(len(self.store.list_projects()), 4)

class AgentesTest(unittest.TestCase):
    def test_registro_sem_duplicados_e_ciclo_coberto(self):
        self.assertEqual(len(AGENTS), len(AGENTS_BY_ID))
        self.assertTrue({a for a,_,_ in CYCLE} <= set(AGENTS_BY_ID))
    def test_agent_invalido_recusado(self):
        good = dict(id="ok", name="Ok", responsibility="Faz.", capabilities=("x",))
        for bad in (dict(id=""), dict(id="Com Espaço"), dict(name=" "), dict(responsibility=""),
                    dict(capabilities=()), dict(capabilities=["x"]), dict(capabilities="xy"),
                    dict(capabilities=("x","x")), dict(capabilities=("X",))):
            with self.assertRaises(ValueError, msg=repr(bad)):
                Agent(**{**good, **bad})
        hash(Agent(**good))  # frozen íntegro continua hasheável
if __name__ == "__main__":
    unittest.main()
