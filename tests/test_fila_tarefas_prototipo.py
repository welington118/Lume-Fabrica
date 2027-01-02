"""Fila de tarefas do Store (sonda prova-fila-tarefas.py, 2026-12-30 21:59).

Antes: create concorrente com a mesma idempotency_key vazava
IntegrityError; complete com result >1_000_000 gravava done ilegivel e o
dependente rodava sobre evidencia quebrada; fail com error >100_000/NUL
gravava pending ilegivel que travava o claim das seguintes; backoff
coagia True/1.9/"5" e vazava OverflowError; recover de esgotada devolvia
pending zumbi (attempts==max) e started_at era comparado como texto;
dependente de failed/blocked ficava pending p/ sempre; payload venenoso
na cabeca fazia todo claim levantar e nada atras rodava.
"""
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

from lume_fabrica.models import Project, TaskStatus
from lume_fabrica.store import Store

PROJECT = Project(id="p1", name="P", repository="o/r", authorized_branch="dev")


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "fabrica.db"
        self.store = Store(self.db_path)
        self.store.add_project(PROJECT)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def task(self, store=None, **kw):
        kw.setdefault("title", "T")
        kw.setdefault("kind", "diagnose")
        return (store or self.store).create_task(
            project_id="p1", agent_id="diagnostics", **kw)

    def raw_status(self, tid):
        return self.store.db.execute(
            "SELECT status FROM tasks WHERE id=?", (tid,)).fetchone()[0]


class CreateConcorrenteTest(Base):
    def _concurrent(self, titles):
        barrier = threading.Barrier(len(titles))
        results = [None] * len(titles)

        def worker(i):
            store = Store(self.db_path)  # nasce na propria thread
            try:
                barrier.wait()
                results[i] = ("ok", self.task(
                    store, title=titles[i], idempotency_key="k-conc"))
            except Exception as exc:  # noqa: BLE001
                results[i] = (type(exc).__name__, str(exc))
            finally:
                store.close()

        threads = [threading.Thread(target=worker, args=(i,))
                   for i in range(len(titles))]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        return results

    def test_mesma_chave_mesmos_dados_devolve_mesmo_id(self):
        results = self._concurrent(["T"] * 8)
        self.assertEqual([r[0] for r in results], ["ok"] * 8, results)
        self.assertEqual(len({r[1] for r in results}), 1, results)
        count = self.store.db.execute(
            "SELECT COUNT(*) FROM tasks").fetchone()[0]
        self.assertEqual(count, 1)

    def test_mesma_chave_divergente_valueerror_nomeado(self):
        results = self._concurrent(["T"] * 4 + ["Outra"] * 4)
        oks = [r for r in results if r[0] == "ok"]
        errs = [r for r in results if r[0] != "ok"]
        # Um titulo vence; os iguais a ele reusam, os divergentes recebem
        # ValueError nomeado (nunca IntegrityError cru).
        self.assertTrue(oks, results)
        self.assertEqual(len({r[1] for r in oks}), 1, results)
        self.assertTrue(all(r[0] == "ValueError" for r in errs), results)

    def test_titulo_controle_e_depends_on_tipo_recusados(self):
        for kw in ({"title": "a\nb"}, {"title": "a\tb"},
                   {"depends_on": 5}, {"depends_on": "12"},
                   {"payload": {1: "a"}}, {"payload": {"x": (1, 2)}}):
            with self.assertRaises(ValueError, msg=str(kw)):
                self.task(**kw)
        # Fluxo legitimo segue.
        tid = self.task(payload={"a": [1, {"b": True}]})
        self.assertEqual(self.store.get_task(tid).payload,
                         {"a": [1, {"b": True}]})


class CompleteFailTetosTest(Base):
    def test_result_acima_do_teto_recusado_running_preservado(self):
        tid = self.task()
        self.store.claim_next_task()
        with self.assertRaises(ValueError):
            self.store.complete_task(tid, {"x": "y" * 1_000_000})
        with self.assertRaises(ValueError):
            self.store.complete_task(tid, {1: "a"})
        self.assertEqual(self.store.get_task(tid).status, TaskStatus.RUNNING)
        pad = 1_000_000 - len(json.dumps({"x": ""}))
        self.store.complete_task(tid, {"x": "y" * pad})  # exato no teto
        task = self.store.get_task(tid)
        self.assertEqual((task.status, len(task.result["x"])),
                         (TaskStatus.DONE, pad))

    def test_error_gigante_truncado_e_fila_segue(self):
        tid = self.task(max_attempts=3)
        nxt = self.task(title="Seguinte")
        self.store.claim_next_task()
        status = self.store.fail_task(
            tid, "e" * 100_001, backoff_seconds=0)
        self.assertEqual(status, TaskStatus.PENDING)
        task = self.store.get_task(tid)  # legivel de novo
        self.assertEqual(len(task.error), 100_000)
        self.assertTrue(task.error.endswith("[truncado]"))
        self.assertEqual(self.store.claim_next_task().id, tid)
        self.store.complete_task(tid, {"ok": True})
        self.assertEqual(self.store.claim_next_task().id, nxt)

    def test_error_nul_sanitizado(self):
        tid = self.task()
        self.store.claim_next_task()
        self.store.fail_task(tid, "a\x00b", backoff_seconds=0)
        self.assertNotIn("\x00", self.store.get_task(tid).error)

    def test_backoff_estrito(self):
        for bad in (True, 1.9, "5", "abc", -5, 10**18,
                    float("nan"), float("inf"), 86_400 * 365):
            tid = self.task(max_attempts=3)
            self.assertEqual(self.store.claim_next_task().id, tid)
            with self.assertRaises(ValueError, msg=repr(bad)):
                self.store.fail_task(tid, "boom", backoff_seconds=bad)
            self.assertEqual(self.store.get_task(tid).status,
                             TaskStatus.RUNNING)
            self.store.fail_task(tid, "boom", backoff_seconds=0)
            self.assertEqual(self.store.claim_next_task().id, tid)
            self.store.complete_task(tid, {"ok": True})
        # Invalido tambem e recusado quando a tarefa esta esgotada.
        tid = self.task(max_attempts=1)
        self.store.claim_next_task()
        with self.assertRaises(ValueError):
            self.store.fail_task(tid, "boom", backoff_seconds="abc")
        self.assertEqual(self.store.fail_task(tid, "boom"),
                         TaskStatus.FAILED)


class RecoverTest(Base):
    def _running(self, started_at, max_attempts=3):
        tid = self.task(max_attempts=max_attempts)
        self.store.claim_next_task()
        self.store.db.execute(
            "UPDATE tasks SET started_at=? WHERE id=?", (started_at, tid))
        self.store.db.commit()
        return tid

    def test_esgotada_vira_failed_e_dependente_blocked(self):
        tid = self.task(max_attempts=1)
        dep = self.task(title="Dep", depends_on=[tid])
        self.store.claim_next_task()
        self.store.db.execute(
            "UPDATE tasks SET started_at='2000-01-01T00:00:00+00:00' "
            "WHERE id=?", (tid,))
        self.store.db.commit()
        self.assertEqual(
            self.store.recover_interrupted(stale_after_minutes=60), 1)
        self.assertEqual(self.store.get_task(tid).status, TaskStatus.FAILED)
        self.assertEqual(self.store.get_task(dep).status, TaskStatus.BLOCKED)
        self.assertIsNone(self.store.claim_next_task())

    def test_stale_teto_e_tipos(self):
        tid = self.task()
        self.store.claim_next_task()
        for bad in (10**12, True, 1.5, "60", -1):
            with self.assertRaises(ValueError, msg=repr(bad)):
                self.store.recover_interrupted(stale_after_minutes=bad)
        self.assertEqual(self.store.get_task(tid).status, TaskStatus.RUNNING)

    def test_started_at_ilegivel_ou_futuro_nao_recupera(self):
        for started in ("lixo", "", "9999-01-01T00:00:00+00:00",
                        "2000-01-01T00:00:00"):
            tid = self._running(started)
            self.assertEqual(
                self.store.recover_interrupted(stale_after_minutes=60), 0,
                started)
            self.assertEqual(self.raw_status(tid), "running", started)
            # Limpa p/ o proximo caso nao reivindicar esta.
            self.store.db.execute(
                "UPDATE tasks SET status='done' WHERE id=?", (tid,))
            self.store.db.commit()

    def test_started_at_null_e_antigo_recuperam(self):
        for started in (None, "2000-01-01T00:00:00+00:00"):
            tid = self._running(started)
            self.assertEqual(
                self.store.recover_interrupted(stale_after_minutes=60), 1,
                started)
            self.assertEqual(self.store.get_task(tid).status,
                             TaskStatus.PENDING)
            self.assertEqual(self.store.claim_next_task().id, tid)
            self.store.complete_task(tid, {"ok": True})


class DependenciaTerminalTest(Base):
    def test_failed_bloqueia_dependentes_transitivos(self):
        a = self.task(title="A", max_attempts=1)
        b = self.task(title="B", depends_on=[a])
        c = self.task(title="C", depends_on=[b])
        self.store.claim_next_task()
        self.assertEqual(self.store.fail_task(a, "boom"), TaskStatus.FAILED)
        self.assertEqual(self.store.get_task(b).status, TaskStatus.BLOCKED)
        self.assertEqual(self.store.get_task(c).status, TaskStatus.BLOCKED)
        self.assertIsNone(self.store.claim_next_task())

    def test_blocked_e_create_sobre_failed_bloqueiam_no_claim(self):
        a = self.task(title="A")
        b = self.task(title="B", depends_on=[a])
        aid = self.store.request_approval(a, "execute", payload={"x": 1})
        self.store.decide_approval(aid, "reject", decided_by="W",
                                   reason="nao")
        livre = self.task(title="Livre")
        self.assertEqual(self.store.claim_next_task().id, livre)
        self.assertEqual(self.store.get_task(b).status, TaskStatus.BLOCKED)
        self.store.complete_task(livre, {"ok": True})
        # Create sobre dependencia ja terminal: nasce pending, o claim
        # seguinte o bloqueia em vez de deixa-lo pending p/ sempre.
        d = self.task(title="D", depends_on=[a])
        self.assertIsNone(self.store.claim_next_task())
        self.assertEqual(self.store.get_task(d).status, TaskStatus.BLOCKED)


class PoisonHeadTest(Base):
    def test_payload_venenoso_nao_trava_seguintes(self):
        poison = self.task(title="Poison")
        nxt = self.task(title="Seguinte")
        self.store.db.execute(
            "UPDATE tasks SET payload='not-json' WHERE id=?", (poison,))
        self.store.db.commit()
        self.assertEqual(self.store.claim_next_task().id, nxt)
        self.store.complete_task(nxt, {"ok": True})
        # Venenosa continua pending, intocada, nunca executada.
        self.assertIsNone(self.store.claim_next_task())
        self.assertEqual(self.raw_status(poison), "pending")
        attempts = self.store.db.execute(
            "SELECT attempts FROM tasks WHERE id=?", (poison,)).fetchone()[0]
        self.assertEqual(attempts, 0)

    def test_dependencia_done_ilegivel_nao_libera_dependente(self):
        a = self.task(title="A")
        b = self.task(title="B", depends_on=[a])
        livre = self.task(title="Livre")
        self.store.claim_next_task()
        self.store.complete_task(a, {"ok": True})
        self.store.db.execute(
            "UPDATE tasks SET result=? WHERE id=?",
            ('{"x":"' + "y" * 1_000_000 + '"}', a))
        self.store.db.commit()
        self.assertEqual(self.store.claim_next_task().id, livre)
        self.assertEqual(self.raw_status(b), "pending")

    def test_next_attempt_at_adulterado_nao_executa(self):
        tid = self.task()
        nxt = self.task(title="Seguinte")
        self.store.db.execute(
            "UPDATE tasks SET next_attempt_at='0000-lixo' WHERE id=?", (tid,))
        self.store.db.commit()
        self.assertEqual(self.store.claim_next_task().id, nxt)
        self.assertEqual(self.raw_status(tid), "pending")


if __name__ == "__main__":
    unittest.main()
