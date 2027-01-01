import sqlite3, sys, tempfile, threading, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parents[1] / "src"))
from lume_fabrica.models import Project
from lume_fabrica.orchestrator import Orchestrator
from lume_fabrica.store import Store

PROJ = Project(id="proj", name="Proj", repository="welington118/Lume-Fabrica",
               authorized_branch="dev/isolada", local_path="")

class AddReportIdempotenteTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "fabrica.db"
        self.store = Store(self.db); self.store.add_project(PROJ)
    def tearDown(self):
        self.store.close(); self.tmp.cleanup()
    def total(self):
        return self.store.db.execute(
            "SELECT COUNT(*) FROM reports").fetchone()[0]

    def test_chave_repetida_mesmo_id_primeira_vence(self):
        a = self.store.add_report("proj", "T", "um", idempotency_key="k:1")
        b = self.store.add_report("proj", "T2", "dois", idempotency_key="k:1")
        self.assertEqual(a, b); self.assertEqual(self.total(), 1)
        body = self.store.db.execute(
            "SELECT body FROM reports WHERE id=?", (a,)).fetchone()[0]
        self.assertEqual(body, "um")

    def test_sem_chave_grava_sempre(self):
        self.store.add_report("proj", "T", "c")
        self.store.add_report("proj", "T", "c")
        self.assertEqual(self.total(), 2)

    def test_concorrente_mesma_chave_um_so(self):
        self.store.close(); ids, errs = [], []
        def w():
            try:
                st = Store(self.db)
                ids.append(st.add_report("proj", "T", "c",
                                         idempotency_key="task:9:report"))
                st.close()
            except Exception as e: errs.append(e)
        ts = [threading.Thread(target=w) for _ in range(8)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.store = Store(self.db)
        self.assertEqual(errs, []); self.assertEqual(len(set(ids)), 1)
        self.assertEqual(self.total(), 1)

    def test_chave_outro_projeto_e_invalida_recusam(self):
        self.store.add_project(Project(
            id="outro", name="O", repository="welington118/Lume-Fabrica",
            authorized_branch="dev/isolada", local_path=""))
        self.store.add_report("proj", "T", "c", idempotency_key="k:1")
        with self.assertRaises(ValueError):
            self.store.add_report("outro", "T", "c", idempotency_key="k:1")
        for bad in ("", " com espaco", "x" * 129, 1, True):
            with self.assertRaises(ValueError):
                self.store.add_report("proj", "T", "c", idempotency_key=bad)

    def test_controle_titulo_e_nul_corpo_recusam(self):
        for title, body in (("a\nb", "c"), ("a\x00b", "c"), ("T", "a\x00b")):
            with self.assertRaises(ValueError):
                self.store.add_report("proj", title, body)
        self.assertEqual(self.total(), 0)

    def test_tx_externa_nao_commita_chamador(self):
        self.store.db.execute("BEGIN")
        self.store.db.execute(
            "INSERT INTO events(level,message,created_at) "
            "VALUES('x','caller','2026-01-01T00:00:00+00:00')")
        self.store.add_report("proj", "T", "c", idempotency_key="k:tx")
        self.assertTrue(self.store.db.in_transaction)
        self.store.db.execute("ROLLBACK")
        self.assertEqual(self.total(), 0)

    def test_orquestrador_recover_nao_duplica_relatorio(self):
        tid = self.store.create_task(
            project_id="proj", agent_id="documentation",
            title="Relatorio", kind="report", max_attempts=3)
        task = self.store.claim_next_task()
        # 1a tentativa grava o efeito e "crasha" antes de concluir.
        first = Orchestrator(self.store)._execute(task)
        self.store.db.execute(
            "UPDATE tasks SET started_at='2026-12-30T00:00:00+00:00' "
            "WHERE id=?", (tid,)); self.store.db.commit()
        res = Orchestrator(self.store).run_until_idle(max_steps=10)
        self.assertEqual(res[0]["status"], "done")
        self.assertEqual(res[0]["result"]["report_id"], first["report_id"])
        self.assertEqual(self.total(), 1)

    def test_migracao_banco_antigo_sem_coluna(self):
        old = Path(self.tmp.name) / "old.db"
        db = sqlite3.connect(old)
        db.execute("CREATE TABLE reports (id INTEGER PRIMARY KEY "
                   "AUTOINCREMENT, project_id TEXT NOT NULL, "
                   "title TEXT NOT NULL, body TEXT NOT NULL, "
                   "created_at TEXT NOT NULL)")
        db.commit(); db.close()
        st = Store(old); st.add_project(PROJ)
        a = st.add_report("proj", "T", "c", idempotency_key="k:old")
        b = st.add_report("proj", "T", "c", idempotency_key="k:old")
        self.assertEqual(a, b); st.close()

if __name__ == "__main__":
    unittest.main()
