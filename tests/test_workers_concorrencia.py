"""Concorrencia entre workers (sonda 2026-12-30 22:14, prototipo).

Achados provados na sonda sobre prototipo-fila: worker antigo apos
recover + novo claim concluia/falhava a tentativa do outro (sem
fencing); add_project concorrente vazava IntegrityError cru; claim
dentro de transacao externa quebrava com OperationalError e complete
commitava a transacao do chamador; abrir Store sob trava de escrita
falhava em seed_agents. Claim x claim, complete x fail, recover x
claim e idempotency_key ja estavam integros e seguem cobertos aqui.
"""
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

from lume_fabrica.models import Project, TaskStatus
from lume_fabrica.store import Store, TaskOwnershipLostError

PROJECT = Project(id="p1", name="P", repository="o/r", authorized_branch="dev")


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "fabrica.db"
        self.store = Store(self.path)
        self.store.add_project(PROJECT)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def task(self, store=None, **kw):
        kw.setdefault("title", "T")
        kw.setdefault("kind", "diagnose")
        return (store or self.store).create_task(
            project_id="p1", agent_id="diagnostics", **kw)

    def parallel(self, fns):
        barrier = threading.Barrier(len(fns))
        results = [None] * len(fns)

        def worker(i):
            store = Store(self.path)
            try:
                barrier.wait()
                results[i] = ("ok", fns[i](store))
            except Exception as exc:  # noqa: BLE001 - teste registra o tipo
                results[i] = (type(exc).__name__, str(exc))
            finally:
                store.close()

        threads = [threading.Thread(target=worker, args=(i,))
                   for i in range(len(fns))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        return results

    def recover_and_reclaim(self, tid):
        """Worker A perde a tarefa: recover stale + claim do worker B."""
        self.store.db.execute(
            "UPDATE tasks SET started_at='2020-01-01T00:00:00+00:00' "
            "WHERE id=?", (tid,))
        self.store.db.commit()
        self.assertEqual(self.store.recover_interrupted(stale_after_minutes=0), 1)
        claimed = self.store.claim_next_task()
        self.assertEqual(claimed.id, tid)
        return claimed


class FencingTest(Base):
    def test_worker_antigo_nao_conclui_tentativa_nova(self):
        tid = self.task()
        a = self.store.claim_next_task()
        b = self.recover_and_reclaim(tid)
        self.assertEqual((a.attempts, b.attempts), (1, 2))
        with self.assertRaises(TaskOwnershipLostError):
            self.store.complete_task(tid, {"v": "A"},
                                     expected_attempts=a.attempts)
        task = self.store.get_task(tid)
        self.assertEqual(task.status, TaskStatus.RUNNING)
        self.assertEqual(task.result, {})
        self.store.complete_task(tid, {"v": "B"},
                                 expected_attempts=b.attempts)
        self.assertEqual(self.store.get_task(tid).result, {"v": "B"})

    def test_worker_antigo_nao_falha_tentativa_nova(self):
        tid = self.task()
        a = self.store.claim_next_task()
        b = self.recover_and_reclaim(tid)
        with self.assertRaises(TaskOwnershipLostError):
            self.store.fail_task(tid, "A-atrasado", backoff_seconds=0,
                                 expected_attempts=a.attempts)
        self.assertEqual(self.store.get_task(tid).status, TaskStatus.RUNNING)
        status = self.store.fail_task(tid, "B-falhou", backoff_seconds=0,
                                      expected_attempts=b.attempts)
        self.assertEqual(status, TaskStatus.PENDING)

    def test_expected_attempts_invalido(self):
        tid = self.task()
        self.store.claim_next_task()
        for bad in (True, 0, -1, 21, "1", 1.0):
            with self.assertRaises(ValueError, msg=repr(bad)):
                self.store.complete_task(tid, {}, expected_attempts=bad)
            with self.assertRaises(ValueError, msg=repr(bad)):
                self.store.fail_task(tid, "x", expected_attempts=bad)
        self.assertEqual(self.store.get_task(tid).status, TaskStatus.RUNNING)


class ExternalTransactionTest(Base):
    def test_claim_participa_e_rollback_desfaz(self):
        tid = self.task()
        self.store.db.execute("BEGIN IMMEDIATE")
        claimed = self.store.claim_next_task()
        self.assertEqual(claimed.id, tid)
        self.assertTrue(self.store.db.in_transaction)
        self.store.db.execute("ROLLBACK")
        task = self.store.get_task(tid)
        self.assertEqual((task.status, task.attempts),
                         (TaskStatus.PENDING, 0))

    def test_complete_nao_commita_transacao_do_chamador(self):
        tid = self.task()
        claimed = self.store.claim_next_task()
        self.store.db.execute("BEGIN IMMEDIATE")
        self.store.db.execute(
            "INSERT INTO events(task_id,level,message,created_at) "
            "VALUES (?,?,?,?)",
            (tid, "info", "do-chamador", "2026-12-30T00:00:00+00:00"))
        self.store.complete_task(tid, {"v": 1},
                                 expected_attempts=claimed.attempts)
        self.assertTrue(self.store.db.in_transaction)
        self.store.db.execute("ROLLBACK")
        self.assertEqual(self.store.get_task(tid).status, TaskStatus.RUNNING)
        n = self.store.db.execute(
            "SELECT COUNT(*) FROM events WHERE message='do-chamador'"
        ).fetchone()[0]
        self.assertEqual(n, 0)


class ConcurrentWorkersTest(Base):
    def test_claim_x_claim_um_vencedor(self):
        tid = self.task()
        results = self.parallel(
            [lambda s: (lambda t: t.id if t else None)(s.claim_next_task())] * 8)
        wins = [r for r in results if r == ("ok", tid)]
        nones = [r for r in results if r == ("ok", None)]
        self.assertEqual((len(wins), len(nones)), (1, 7), results)

    def test_add_project_concorrente_identico_idempotente(self):
        results = self.parallel([lambda s: s.add_project(PROJECT)] * 8)
        self.assertTrue(all(r[0] == "ok" for r in results), results)

    def test_add_project_concorrente_divergente_sem_integrity_error(self):
        other = Project(id="p1", name="Outro", repository="o/r",
                        authorized_branch="dev")
        results = self.parallel([lambda s: s.add_project(other)] * 8)
        kinds = sorted({r[0] for r in results})
        self.assertEqual(kinds, ["ValueError"], results)
        self.assertEqual(self.store.get_project("p1").name, "P")

    def test_abrir_store_sob_trava_de_escrita(self):
        tid = self.task()
        self.store.db.execute("BEGIN IMMEDIATE")
        self.store.db.execute("UPDATE tasks SET title=title WHERE id=?",
                              (tid,))
        try:
            other = Store(self.path)  # seed identico: sem escrita, nao trava
            try:
                self.assertEqual(other.get_task(tid).id, tid)
            finally:
                other.close()
        finally:
            self.store.db.execute("ROLLBACK")


if __name__ == "__main__":
    unittest.main()
