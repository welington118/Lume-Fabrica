import sys, tempfile, threading, time, unittest
from collections import Counter
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parents[1] / "src"))
from lume_fabrica.models import Project
from lume_fabrica.orchestrator import Orchestrator
from lume_fabrica.store import Store

PROJ = Project(id="proj", name="Proj", repository="welington118/Lume-Fabrica",
               authorized_branch="dev/isolada", local_path="")

class RunUntilIdleWorkersTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "fabrica.db"
        self.store = Store(self.db); self.store.add_project(PROJ)
    def tearDown(self):
        self.store.close(); self.tmp.cleanup()
    def mk(self, n, kind="plan", **kw):
        return [self.store.create_task(project_id="proj", agent_id="orchestrator",
                title=f"T{i}", kind=kind, **kw) for i in range(n)]

    def test_falha_terminal_nao_para_drenagem(self):
        self.store.create_task(project_id="proj", agent_id="orchestrator",
            title="Ruim", kind="kind-desconhecido", max_attempts=1)
        good = self.mk(3)
        res = Orchestrator(self.store).run_until_idle(max_steps=100)
        self.assertEqual([r["status"] for r in res],
                         ["failed", "done", "done", "done"])
        self.assertEqual(self.store.status()["tasks_by_status"],
                         {"failed": 1, "done": 3})

    def test_result_gigante_vira_falha_sem_travar_running(self):
        ids = self.mk(2)
        o = Orchestrator(self.store)
        o._execute = lambda t: {"blob": "x" * 1_100_000}
        res = o.run_until_idle(max_steps=100)
        # attempts<max: volta pending com backoff, nao fica running
        self.assertEqual([r["status"] for r in res], ["pending", "pending"])
        self.assertEqual(self.store.status()["tasks_by_status"], {"pending": 2})

    def test_dois_workers_sem_duplicar(self):
        ids = self.mk(20); self.store.close()
        executed = Counter(); lock = threading.Lock()
        def worker():
            st = Store(self.db); o = Orchestrator(st); orig = o._execute
            def spy(task):
                with lock: executed[task.id] += 1
                time.sleep(0.01); return orig(task)
            o._execute = spy; o.run_until_idle(max_steps=100); st.close()
        ts = [threading.Thread(target=worker) for _ in range(2)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.store = Store(self.db)
        self.assertEqual(sum(executed.values()), 20)
        self.assertTrue(all(c == 1 for c in executed.values()))
        self.assertEqual(self.store.status()["tasks_by_status"], {"done": 20})

    def test_ownership_lost_nao_sobrescreve(self):
        tid = self.store.create_task(project_id="proj", agent_id="documentation",
            title="Relatorio", kind="report", max_attempts=3)
        self.store.close()
        started, release = threading.Event(), threading.Event(); out = {}
        def worker_a():
            st = Store(self.db); o = Orchestrator(st); orig = o._execute
            def slow(task):
                started.set(); release.wait(10); return orig(task)
            o._execute = slow; out["A"] = o.run_until_idle(max_steps=10); st.close()
        ta = threading.Thread(target=worker_a); ta.start(); started.wait(10)
        s = Store(self.db)
        s.db.execute("UPDATE tasks SET started_at='2026-12-30T00:00:00+00:00' WHERE id=?", (tid,))
        s.db.commit(); s.close()
        st = Store(self.db); out["B"] = Orchestrator(st).run_until_idle(max_steps=10); st.close()
        release.set(); ta.join()
        self.store = Store(self.db)
        self.assertEqual(out["A"][0]["status"], "ownership_lost")
        self.assertEqual(out["B"][0]["status"], "done")
        self.assertEqual(self.store.status()["tasks_by_status"], {"done": 1})

if __name__ == "__main__":
    unittest.main()
