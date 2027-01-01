import sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parents[1] / "src"))
from lume_fabrica.models import Project
from lume_fabrica.orchestrator import Orchestrator
from lume_fabrica.retrying import (RetryBudgetExhaustedError,
                                   RetryCancelledError, RetryPolicy,
                                   call_with_retry)
from lume_fabrica.store import Store, StoreBusyError, TaskOwnershipLostError

PROJ = Project(id="proj", name="Proj", repository="welington118/Lume-Fabrica",
               authorized_branch="dev/isolada", local_path="")
FAST = RetryPolicy(max_attempts=4, base_delay_seconds=0.1,
                   max_delay_seconds=0.4, max_total_seconds=5)


def busy():
    raise StoreBusyError("banco ocupado (mock)")


class HelperTest(unittest.TestCase):
    def test_transitorio_depois_sucesso(self):
        calls, sleeps = {"n": 0}, []
        def fn():
            calls["n"] += 1
            if calls["n"] < 3:
                busy()
            return "ok"
        out = call_with_retry(fn, idempotent=True, policy=FAST,
                              sleep=sleeps.append, rng=lambda: 1.0)
        self.assertEqual(out, "ok")
        self.assertEqual(calls["n"], 3)
        self.assertEqual(sleeps, [0.1, 0.2])  # exponencial, teto respeitado

    def test_orcamento_esgotado_erro_tipado(self):
        calls = {"n": 0}
        def fn():
            calls["n"] += 1
            busy()
        with self.assertRaises(RetryBudgetExhaustedError) as ctx:
            call_with_retry(fn, idempotent=True, policy=FAST,
                            sleep=lambda s: None, rng=lambda: 0.0)
        self.assertEqual(calls["n"], FAST.max_attempts)
        self.assertEqual(ctx.exception.attempts, FAST.max_attempts)
        self.assertIsInstance(ctx.exception.last_error, StoreBusyError)

    def test_orcamento_de_tempo_para_antes_de_dormir(self):
        clock = {"t": 0.0}
        policy = RetryPolicy(max_attempts=10, base_delay_seconds=1,
                             max_delay_seconds=10, max_total_seconds=1.5)
        with self.assertRaises(RetryBudgetExhaustedError) as ctx:
            call_with_retry(busy, idempotent=True, policy=policy,
                            sleep=lambda s: clock.__setitem__(
                                "t", clock["t"] + s),
                            rng=lambda: 1.0, clock=lambda: clock["t"])
        self.assertEqual(ctx.exception.attempts, 2)  # 1s dormido, 2s nao cabe

    def test_nao_idempotente_nunca_repete(self):
        calls = {"n": 0}
        def fn():
            calls["n"] += 1
            busy()
        with self.assertRaises(StoreBusyError):  # erro original, sem embrulho
            call_with_retry(fn, policy=FAST, sleep=lambda s: None)
        self.assertEqual(calls["n"], 1)

    def test_erro_nao_retryable_propaga_na_hora(self):
        calls = {"n": 0}
        def fn():
            calls["n"] += 1
            raise ValueError("dado recusado")
        with self.assertRaises(ValueError):
            call_with_retry(fn, idempotent=True, policy=FAST,
                            sleep=lambda s: None)
        self.assertEqual(calls["n"], 1)

    def test_cancelamento_antes_da_primeira_nao_executa(self):
        calls = {"n": 0}
        with self.assertRaises(RetryCancelledError):
            call_with_retry(lambda: calls.__setitem__("n", 1),
                            idempotent=True, policy=FAST,
                            is_cancelled=lambda: True)
        self.assertEqual(calls["n"], 0)

    def test_cancelamento_durante_backoff_para(self):
        state = {"cancel": False, "n": 0}
        def fn():
            state["n"] += 1
            busy()
        with self.assertRaises(RetryCancelledError):
            call_with_retry(fn, idempotent=True, policy=FAST,
                            sleep=lambda s: state.__setitem__("cancel", True),
                            rng=lambda: 0.0,
                            is_cancelled=lambda: state["cancel"])
        self.assertEqual(state["n"], 1)

    def test_jitter_limitado_e_deterministico(self):
        policy = RetryPolicy(base_delay_seconds=0.2, max_delay_seconds=0.5)
        for index, step in ((0, 0.2), (1, 0.4), (2, 0.5), (9, 0.5)):
            self.assertEqual(policy.delay_for(index, lambda: 0.0), step / 2)
            self.assertEqual(policy.delay_for(index, lambda: 1.0), step)
            mid = policy.delay_for(index, lambda: 0.5)
            self.assertTrue(step / 2 <= mid <= step)
        # rng fora de [0,1] e limitado, nunca fura o teto
        self.assertEqual(policy.delay_for(0, lambda: 99.0), 0.2)
        self.assertEqual(policy.delay_for(0, lambda: -5.0), 0.1)

    def test_politica_invalida_recusada(self):
        for kwargs in ({"max_attempts": 0}, {"max_attempts": True},
                       {"base_delay_seconds": -1},
                       {"base_delay_seconds": 2, "max_delay_seconds": 1},
                       {"max_total_seconds": -1}):
            with self.assertRaises(ValueError, msg=str(kwargs)):
                RetryPolicy(**kwargs)


class OrchestratorBusyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.tmp.name) / "f.db")
        self.store.add_project(PROJ)
        self.sleeps = []
    def tearDown(self):
        self.store.close(); self.tmp.cleanup()
    def orch(self, **kw):
        return Orchestrator(self.store, retry_policy=FAST,
                            retry_sleep=self.sleeps.append,
                            retry_rng=lambda: 1.0, **kw)
    def mk(self, kind="plan", agent="orchestrator", **kw):
        return self.store.create_task(project_id="proj", agent_id=agent,
                                      title="T", kind=kind, **kw)

    def test_claim_busy_transitorio_executa_uma_vez(self):
        tid = self.mk()
        orig, calls = self.store.claim_next_task, {"n": 0}
        def flaky():
            calls["n"] += 1
            if calls["n"] <= 2:
                busy()
            return orig()
        self.store.claim_next_task = flaky
        res = self.orch().run_once()
        self.assertEqual(res["status"], "done")
        t = self.store.get_task(tid)
        self.assertEqual((t.status.value, t.attempts), ("done", 1))

    def test_claim_busy_esgotado_nao_consume_nem_propaga(self):
        tid = self.mk()
        self.store.claim_next_task = busy
        res = self.orch().run_once()
        self.assertEqual((res["ran"], res["status"]), (False, "store_busy"))
        t = self.store.get_task(tid)
        self.assertEqual((t.status.value, t.attempts), ("pending", 0))

    def test_complete_busy_1x_conclui_sem_duplicar(self):
        tid = self.mk(kind="report", agent="documentation")
        orig, calls = self.store.complete_task, {"n": 0}
        def flaky(*a, **k):
            calls["n"] += 1
            if calls["n"] == 1:
                busy()
            return orig(*a, **k)
        self.store.complete_task = flaky
        res = self.orch().run_once()
        self.assertEqual(res["status"], "done")
        self.assertEqual(self.store.status()["reports_total"], 1)
        self.assertEqual(self.store.get_task(tid).attempts, 1)

    def test_complete_busy_esgotado_fica_running_sem_falhar(self):
        tid = self.mk()
        self.store.complete_task = lambda *a, **k: busy()
        res = self.orch().run_once()
        self.assertEqual(res["status"], "store_busy")
        t = self.store.get_task(tid)
        self.assertEqual((t.status.value, t.attempts), ("running", 1))

    def test_execute_busy_libera_sem_consumir_nem_falhar(self):
        tid = self.mk(max_attempts=1)  # antes: 'failed' terminal
        o = self.orch(); o._execute = lambda t: busy()
        res = o.run_once()
        self.assertEqual((res["status"], res["transient"]),
                         ("pending", "store_busy"))
        t = self.store.get_task(tid)
        self.assertEqual((t.status.value, t.attempts), ("pending", 0))
        self.assertIsNotNone(t.next_attempt_at)  # sem loop quente

    def test_fail_busy_1x_registra_falha_real(self):
        tid = self.mk()
        orig, calls = self.store.fail_task, {"n": 0}
        def flaky(*a, **k):
            calls["n"] += 1
            if calls["n"] == 1:
                busy()
            return orig(*a, **k)
        self.store.fail_task = flaky
        o = self.orch()
        o._execute = lambda t: (_ for _ in ()).throw(RuntimeError("real"))
        res = o.run_once()
        self.assertEqual(res["status"], "pending")
        t = self.store.get_task(tid)
        self.assertEqual(t.attempts, 1)  # falha real consome, como antes
        self.assertIn("real", t.error)

    def test_fencing_durante_backoff_nao_sobrescreve(self):
        tid = self.mk()
        orig, calls = self.store.complete_task, {"n": 0}
        def flaky(*a, **k):
            calls["n"] += 1
            if calls["n"] == 1:
                # recover + novo claim durante o backoff (mock direto)
                self.store.db.execute(
                    "UPDATE tasks SET attempts=attempts+1 WHERE id=?", (tid,))
                self.store.db.commit()
                busy()
            return orig(*a, **k)
        self.store.complete_task = flaky
        res = self.orch().run_once()
        self.assertEqual(res["status"], "ownership_lost")
        t = self.store.get_task(tid)
        self.assertEqual((t.status.value, t.attempts), ("running", 2))

    def test_run_until_idle_para_em_store_busy(self):
        self.mk(); self.mk()
        calls = {"n": 0}
        def always_busy():
            calls["n"] += 1
            busy()
        self.store.claim_next_task = always_busy
        res = self.orch().run_until_idle(max_steps=100)
        self.assertEqual(res, [])
        self.assertEqual(calls["n"], FAST.max_attempts)  # sem loop quente

    def test_release_claim_fencing_e_decremento(self):
        tid = self.mk()
        task = self.store.claim_next_task()
        with self.assertRaises(TaskOwnershipLostError):
            self.store.release_claim(tid, "x", expected_attempts=task.attempts + 1)
        self.store.release_claim(tid, "transitorio",
                                 expected_attempts=task.attempts,
                                 delay_seconds=0)
        t = self.store.get_task(tid)
        self.assertEqual((t.status.value, t.attempts), ("pending", 0))


if __name__ == "__main__":
    unittest.main()
