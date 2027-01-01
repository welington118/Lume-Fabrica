"""Contrato de consumo de aprovação: expiração no consume e corrida find/consume."""
import sys, tempfile, threading, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parents[1] / "src"))
from lume_fabrica.executors import ExecutionRequest, ExecutionStatus, MockExecutor, run_gated
from lume_fabrica.models import ApprovalStatus, Project
from lume_fabrica.store import Store


class ConsumoAprovacaoTest(unittest.TestCase):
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
        self.store.close(); self.tmp.cleanup()

    def aprovada(self, **kw):
        aid = self.store.request_approval(self.tid, "execute", payload={"a": 1}, **kw)
        self.store.decide_approval(aid, "approve", decided_by="Welington")
        return aid

    def test_expirada_nao_consome_direto(self):
        aid = self.aprovada(expires_in_minutes=60)
        with self.store.db:
            self.store.db.execute(
                "UPDATE approvals SET expires_at='2000-01-01T00:00:00+00:00' WHERE id=?", (aid,))
        self.assertIsNone(self.store.find_approved(self.tid, "execute", {"a": 1}))
        with self.assertRaises(ValueError):
            self.store.consume_approval(aid)
        self.assertEqual(self.store.get_approval(aid).status, ApprovalStatus.APPROVED)

    def test_valida_consome_uma_vez(self):
        aid = self.aprovada(expires_in_minutes=60)
        self.assertEqual(self.store.consume_approval(aid).status, ApprovalStatus.CONSUMED)
        with self.assertRaises(ValueError):
            self.store.consume_approval(aid)

    def test_concorrente_exatamente_um_vence(self):
        aid = self.aprovada()
        self.store.close()
        outcomes = []
        def worker():
            st = Store(self.root / "f.db")
            try:
                st.consume_approval(aid); outcomes.append("ok")
            except ValueError:
                outcomes.append("recusado")
            finally:
                st.close()
        ts = [threading.Thread(target=worker) for _ in range(8)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.store = Store(self.root / "f.db")
        self.assertEqual(outcomes.count("ok"), 1)
        self.assertEqual(outcomes.count("recusado"), 7)

    def test_corrida_run_gated_retorna_esperando_sem_crash(self):
        req = ExecutionRequest(task_id=self.tid, instruction="corrigir X",
                               workdir=str(self.root), current_branch="dev/x",
                               target_branch="dev/x")
        mock = MockExecutor()
        first = run_gated(self.store, mock, req)
        self.assertEqual(first.status, ExecutionStatus.WAITING_APPROVAL)
        pend = [a for a in self.store.list_approvals()
                if a.status is ApprovalStatus.PENDING]
        self.store.decide_approval(pend[0].id, "approve", decided_by="Welington")
        orig = self.store.consume_approval
        def racing(aid):
            other = Store(self.root / "f.db"); other.consume_approval(aid); other.close()
            return orig(aid)
        self.store.consume_approval = racing
        result = run_gated(self.store, mock, req)  # não pode levantar
        self.assertEqual(result.status, ExecutionStatus.WAITING_APPROVAL)
        self.assertTrue(any(a.status is ApprovalStatus.PENDING
                            for a in self.store.list_approvals()))


if __name__ == "__main__":
    unittest.main()
