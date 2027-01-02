"""Guardas de transição/validação da Store (auditoria 2026-12-21 19:41).

Antes: complete_task concluía tarefa pending e sobrescrevia evidência de
done, fail_task ressuscitava done, request_approval criava aprovação órfã
e reabria terminal, create_task aceitava max_attempts<=0 (zumbi), payload
não-dict e idempotency_key divergente em silêncio, e
recover_interrupted(negativo) recuperaria tarefa recém-iniciada.
"""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

from lume_fabrica.models import Project, TaskStatus
from lume_fabrica.orchestrator import Orchestrator
from lume_fabrica.store import Store

PROJECT = Project(id="p1", name="P", repository="o/r", authorized_branch="dev")


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.tmp.name) / "fabrica.db")
        self.store.add_project(PROJECT)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def task(self, **kw):
        kw.setdefault("title", "T")
        kw.setdefault("kind", "diagnose")
        return self.store.create_task(
            project_id="p1", agent_id="diagnostics", **kw)


class CompleteFailGuardTest(Base):
    def test_complete_only_from_running_and_evidence_not_overwritten(self):
        tid = self.task()
        with self.assertRaises(ValueError):  # pending, nunca reivindicada
            self.store.complete_task(tid, {"r": 1})
        self.assertEqual(self.store.claim_next_task().id, tid)
        self.store.complete_task(tid, {"r": 1})
        with self.assertRaises(ValueError):  # segunda conclusão sobrescreveria
            self.store.complete_task(tid, {"r": 2})
        task = self.store.get_task(tid)
        self.assertEqual((task.status, task.result), (TaskStatus.DONE, {"r": 1}))

    def test_complete_nonexistent_and_bad_result(self):
        with self.assertRaises(KeyError):
            self.store.complete_task(999, {})
        tid = self.task()
        self.store.claim_next_task()
        with self.assertRaises(ValueError):
            self.store.complete_task(tid, ["não-dict"])
        with self.assertRaises(ValueError):
            self.store.complete_task(tid, {"x": object()})
        self.assertEqual(self.store.get_task(tid).status, TaskStatus.RUNNING)

    def test_fail_only_from_running_done_not_resurrected(self):
        tid = self.task()
        with self.assertRaises(ValueError):  # pending
            self.store.fail_task(tid, "boom", backoff_seconds=0)
        self.store.claim_next_task()
        self.store.complete_task(tid, {"ok": True})
        with self.assertRaises(ValueError):  # done não volta p/ pending
            self.store.fail_task(tid, "boom", backoff_seconds=0)
        task = self.store.get_task(tid)
        self.assertEqual((task.status, task.result), (TaskStatus.DONE, {"ok": True}))
        with self.assertRaises(KeyError):
            self.store.fail_task(999, "boom")


class CreateTaskValidationTest(Base):
    def test_invalid_fields_rejected(self):
        for kw in ({"max_attempts": 0}, {"max_attempts": -1},
                   {"max_attempts": True}, {"max_attempts": 21},
                   {"title": "  "}, {"title": "x" * 201},
                   {"kind": ""}, {"kind": "Com Espaço"}, {"kind": "9abc"},
                   {"payload": [1, 2]}, {"payload": {"x": object()}},
                   {"payload": {"x": "y" * 70_000}},
                   {"depends_on": ["1"]}, {"idempotency_key": "  "}):
            with self.assertRaises(ValueError, msg=str(kw)[:60]):
                self.task(**kw)

    def test_unknown_references_are_named_keyerrors(self):
        with self.assertRaises(KeyError):
            self.store.create_task(project_id="nope", agent_id="tests",
                                   title="T", kind="k")
        with self.assertRaises(KeyError):
            self.store.create_task(project_id="p1", agent_id="nope",
                                   title="T", kind="k")
        with self.assertRaises(KeyError):
            self.task(depends_on=[999])

    def test_idempotency_same_data_ok_divergent_refused(self):
        tid = self.task(idempotency_key="k1", payload={"a": 1})
        self.assertEqual(
            self.task(idempotency_key="k1", payload={"a": 1}), tid)
        for kw in ({"title": "Outra"}, {"kind": "plan"},
                   {"payload": {"a": 2}}, {"max_attempts": 5}):
            with self.assertRaises(ValueError, msg=str(kw)):
                self.task(idempotency_key="k1", **{"payload": {"a": 1}, **kw})


class ApprovalReportGuardTest(Base):
    def test_request_approval_orphan_empty_and_terminal_refused(self):
        with self.assertRaises(KeyError):
            self.store.request_approval(999, "push")
        tid = self.task()
        with self.assertRaises(ValueError):
            self.store.request_approval(tid, "  ")
        with self.assertRaises(ValueError):
            self.store.request_approval(tid, "push", expires_in_minutes=0)
        self.store.claim_next_task()
        self.store.complete_task(tid, {"ok": True})
        with self.assertRaises(ValueError):  # done é terminal
            self.store.request_approval(tid, "push")
        self.assertEqual(self.store.get_task(tid).status, TaskStatus.DONE)
        self.assertEqual(self.store.list_approvals(), [])

    def test_decide_requires_task_waiting_approval(self):
        tid = self.task()
        approval_id = self.store.request_approval(tid, "execute")
        with self.store.db:  # tarefa saiu da espera por outro caminho
            self.store.db.execute(
                "UPDATE tasks SET status='done' WHERE id=?", (tid,))
        with self.assertRaises(ValueError):
            self.store.decide_approval(approval_id, "approve", decided_by="W")
        self.assertEqual(self.store.get_task(tid).status, TaskStatus.DONE)

    def test_add_report_orphan_and_empty_refused(self):
        with self.assertRaises(KeyError):
            self.store.add_report("nope", "T", "corpo")
        with self.assertRaises(ValueError):
            self.store.add_report("p1", "  ", "corpo")
        self.assertGreater(self.store.add_report("p1", "T", "corpo"), 0)

    def test_recover_negative_and_log_guards(self):
        tid = self.task()
        self.store.claim_next_task()
        with self.assertRaises(ValueError):
            self.store.recover_interrupted(stale_after_minutes=-5)
        # Tarefa recém-iniciada não foi recuperada pelo valor inválido.
        self.assertEqual(self.store.get_task(tid).status, TaskStatus.RUNNING)
        with self.assertRaises(KeyError):
            self.store.log(999, "evento órfão")
        with self.assertRaises(ValueError):
            self.store.log(tid, "x", level="debug")


class OrchestratorGuardTest(Base):
    def test_run_until_idle_and_cycle_id_validation(self):
        orchestrator = Orchestrator(self.store)
        for bad in (0, -1, True):
            with self.assertRaises(ValueError):
                orchestrator.run_until_idle(max_steps=bad)
        with self.assertRaises(ValueError):
            orchestrator.create_cycle(PROJECT, cycle_id="  ")
        # Fluxo legítimo segue: ciclo idempotente roda 7/7.
        ids = orchestrator.create_cycle(PROJECT, cycle_id="c1")
        self.assertEqual(orchestrator.create_cycle(PROJECT, cycle_id="c1"), ids)
        results = orchestrator.run_until_idle()
        self.assertEqual([r["status"] for r in results], ["done"] * 7)


if __name__ == "__main__":
    unittest.main()
