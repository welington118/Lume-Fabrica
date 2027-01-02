import tempfile, threading, unittest
from pathlib import Path
from lume_fabrica.store import Store
from lume_fabrica.models import Project

def mk(d):
    s = Store(Path(d) / "db.sqlite")
    s.add_project(Project(id="p1", name="P", repository="o/r",
                          authorized_branch="dev/x"))
    return s

class EfeitosOutrosTest(unittest.TestCase):
    def test_log_nao_commita_nem_rollback_chamador(self):
        with tempfile.TemporaryDirectory() as d:
            s = mk(d)
            s.db.execute("BEGIN")
            s.db.execute("INSERT INTO events(level,message,created_at) "
                         "VALUES('info','caller','2026-01-01T00:00:00+00:00')")
            s.log(None, "ola")
            self.assertTrue(s.db.in_transaction)
            s.db.execute("ROLLBACK")
            self.assertEqual(s.db.execute(
                "select count(*) from events where message in ('caller','ola')"
            ).fetchone()[0], 0)
            # falha tambem nao faz rollback do chamador
            s.db.execute("CREATE TRIGGER fl BEFORE INSERT ON events "
                         "WHEN NEW.message='BOOM' BEGIN "
                         "SELECT RAISE(ABORT,'boom'); END")
            s.db.execute("BEGIN")
            s.db.execute("INSERT INTO events(level,message,created_at) "
                         "VALUES('info','caller2','2026-01-01T00:00:00+00:00')")
            with self.assertRaises(Exception):
                s.log(None, "BOOM")
            self.assertTrue(s.db.in_transaction)
            s.db.execute("COMMIT")
            self.assertEqual(s.db.execute(
                "select count(*) from events where message='caller2'"
            ).fetchone()[0], 1)

    def test_log_nul_recusado(self):
        with tempfile.TemporaryDirectory() as d:
            s = mk(d)
            with self.assertRaises(ValueError):
                s.log(None, "a\x00b")

    def test_chave_tarefa_estrita_sem_duplicata(self):
        with tempfile.TemporaryDirectory() as d:
            s = mk(d)
            a = s.db.execute("select id from agents limit 1").fetchone()[0]
            i1 = s.create_task(project_id="p1", agent_id=a, title="TK",
                               kind="code", idempotency_key="k1")
            for bad in (" k1 ", "k1\n", "k 1", "", "x" * 129):
                with self.assertRaises(ValueError):
                    s.create_task(project_id="p1", agent_id=a, title="TK",
                                  kind="code", idempotency_key=bad)
            i2 = s.create_task(project_id="p1", agent_id=a, title="TK",
                               kind="code", idempotency_key="k1")
            self.assertEqual(i1, i2)

    def test_nome_projeto_controle_recusado(self):
        with tempfile.TemporaryDirectory() as d:
            s = mk(d)
            with self.assertRaises(ValueError):
                s.add_project(Project(id="p3", name="a\nb", repository="o/r",
                                      authorized_branch="dev/x"))

    def test_concorrencia_efeitos(self):
        with tempfile.TemporaryDirectory() as d:
            s = mk(d)
            a = s.db.execute("select id from agents limit 1").fetchone()[0]
            ids, errs = [], []
            def wc():
                try:
                    ids.append(Store(Path(d) / "db.sqlite").create_task(
                        project_id="p1", agent_id=a, title="TK", kind="code",
                        idempotency_key="kc"))
                except Exception as e:
                    errs.append(e)
            ts = [threading.Thread(target=wc) for _ in range(8)]
            [t.start() for t in ts]; [t.join() for t in ts]
            self.assertEqual(errs, [])
            self.assertEqual(len(set(ids)), 1)

if __name__ == "__main__":
    unittest.main()
