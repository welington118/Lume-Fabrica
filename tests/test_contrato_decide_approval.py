"""Contrato de decide_approval: atomicidade, expiração e validação prévia."""
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))
from lume_fabrica.executors import (  # noqa: E402
    ExecutionRequest, ExecutionStatus, MockExecutor, run_gated)
from lume_fabrica.models import ApprovalStatus, Project, TaskStatus  # noqa: E402
from lume_fabrica.store import ApprovalUnavailableError, Store  # noqa: E402


class DecideApprovalTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = Store(self.root / "f.db")
        self.store.add_project(Project(
            id="p", name="P", repository="welington118/Lume-Fabrica",
            authorized_branch="dev", local_path=str(self.root)))
        self.tid = self.store.create_task(
            project_id="p", agent_id="kotlin-java", title="T",
            kind="implement", max_attempts=2)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def pending(self, **kw):
        return self.store.request_approval(
            self.tid, "execute", payload={"a": 1}, **kw)

    def test_concorrente_exatamente_um_decide(self):
        aid = self.pending()
        self.store.close()
        outcomes = []

        def worker(i):
            st = Store(self.root / "f.db")
            try:
                dec = "approve" if i % 2 == 0 else "reject"
                st.decide_approval(aid, dec, decided_by=f"W{i}", reason="m")
                outcomes.append("ok")
            except ValueError:
                outcomes.append("recusado")
            finally:
                st.close()

        ts = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.store = Store(self.root / "f.db")
        self.assertEqual(outcomes.count("ok"), 1)
        self.assertEqual(outcomes.count("recusado"), 7)
        pair = (self.store.get_approval(aid).status,
                self.store.get_task(self.tid).status)
        self.assertIn(pair, {(ApprovalStatus.APPROVED, TaskStatus.PENDING),
                             (ApprovalStatus.REJECTED, TaskStatus.BLOCKED)})

    def test_expirada_recusa_e_marca_expired_uma_vez(self):
        aid = self.pending(expires_in_minutes=60)
        with self.store.db:
            self.store.db.execute(
                "UPDATE approvals SET expires_at='2000-01-01T00:00:00+00:00' "
                "WHERE id=?", (aid,))
        with self.assertRaises(ValueError):
            self.store.decide_approval(aid, "approve", decided_by="Welington")
        self.assertEqual(self.store.get_approval(aid).status,
                         ApprovalStatus.EXPIRED)
        self.assertEqual(self.store.get_task(self.tid).status,
                         TaskStatus.WAITING_APPROVAL)

    def test_tetos_e_tipos_recusam_sem_gravar(self):
        aid = self.pending()
        casos = [
            lambda: self.store.decide_approval(
                aid, "approve", decided_by="W" * 201),
            lambda: self.store.decide_approval(
                aid, "approve", decided_by="W\x00X"),
            lambda: self.store.decide_approval(
                aid, "reject", decided_by="W", reason="r" * 10001),
            lambda: self.store.decide_approval(
                aid, "approve", decided_by=None),
            lambda: self.store.decide_approval(
                aid, ["approve"], decided_by="W"),
            lambda: self.store.decide_approval(
                True, "approve", decided_by="W"),
            lambda: self.store.decide_approval(
                "1", "approve", decided_by="W"),
            lambda: self.store.decide_approval(
                1.0, "approve", decided_by="W"),
        ]
        for caso in casos:
            with self.assertRaises(ValueError):
                caso()
            self.assertEqual(self.store.get_approval(aid).status,
                             ApprovalStatus.PENDING)
        # E a decisão válida continua possível depois das recusas.
        decided = self.store.decide_approval(
            aid, "approve", decided_by="Welington")
        self.assertEqual(decided.status, ApprovalStatus.APPROVED)

    def test_retry_no_teto_grava_motivo_na_tarefa(self):
        aid = self.pending()
        with self.store.db:
            self.store.db.execute(
                "UPDATE approvals SET retry_count=3 WHERE id=?", (aid,))
        decided = self.store.decide_approval(
            aid, "retry", decided_by="Welington", reason="tentar de novo")
        self.assertEqual(decided.status, ApprovalStatus.REJECTED)
        task = self.store.get_task(self.tid)
        self.assertEqual(task.status, TaskStatus.BLOCKED)
        self.assertIn("teto de 3 retries", task.error)

    def test_consume_indisponivel_eh_excecao_tipada(self):
        aid = self.pending()
        self.store.decide_approval(aid, "approve", decided_by="Welington")
        self.store.consume_approval(aid)
        with self.assertRaises(ApprovalUnavailableError):
            self.store.consume_approval(aid)

    def test_run_gated_nao_mascara_valueerror_generico(self):
        req = ExecutionRequest(
            task_id=self.tid, instruction="corrigir X",
            workdir=str(self.root), current_branch="dev/x",
            target_branch="dev/x")
        mock = MockExecutor()
        first = run_gated(self.store, mock, req)
        self.assertEqual(first.status, ExecutionStatus.WAITING_APPROVAL)
        pend = [a for a in self.store.list_approvals()
                if a.status is ApprovalStatus.PENDING]
        self.store.decide_approval(pend[0].id, "approve",
                                   decided_by="Welington")

        def broken(_aid):
            raise ValueError("linha gravada inválida (simulado)")

        self.store.consume_approval = broken
        with self.assertRaises(ValueError):
            run_gated(self.store, mock, req)


if __name__ == "__main__":
    unittest.main()
