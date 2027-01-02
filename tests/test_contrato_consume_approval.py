"""Contrato consume_approval: gate final (tarefa terminal, tempo, id)."""
import sys, tempfile, unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from lume_fabrica.models import ApprovalStatus, Project
from lume_fabrica.store import ApprovalUnavailableError, Store


class ConsumeApprovalTest(unittest.TestCase):
    def make(self, exp=60):
        d = tempfile.TemporaryDirectory(); root = Path(d.name)
        s = Store(root / "f.db")
        s.add_project(Project(id="p", name="P", repository="welington118/Lume-Fabrica",
                              authorized_branch="dev", local_path=str(root)))
        tid = s.create_task(project_id="p", agent_id="kotlin-java", title="T",
                            kind="implement", max_attempts=2)
        aid = s.request_approval(tid, "execute", payload={"a": 1},
                                 expires_in_minutes=exp)
        s.decide_approval(aid, "approve", decided_by="W")
        self.addCleanup(d.cleanup); self.addCleanup(s.close)
        return s, tid, aid

    def tamper(self, s, sql, params):
        with s.db:
            s.db.execute(sql, params)

    def test_id_estrito(self):
        s, tid, aid = self.make()
        for v in [True, "1", 1.0, None, 0, -1, 2**63]:
            with self.assertRaises(ValueError):
                s.consume_approval(v)
        self.assertEqual(s.get_approval(aid).status, ApprovalStatus.APPROVED)
        self.assertEqual(s.consume_approval(aid).status, ApprovalStatus.CONSUMED)

    def test_tarefa_terminal_recusa_tipado_sem_mutar(self):
        for st in ["done", "failed", "blocked"]:
            s, tid, aid = self.make()
            self.tamper(s, "UPDATE tasks SET status=? WHERE id=?", (st, tid))
            with self.assertRaises(ApprovalUnavailableError):
                s.consume_approval(aid)
            self.assertEqual(s.get_approval(aid).status, ApprovalStatus.APPROVED)

    def test_tarefa_nao_terminal_consome(self):
        for st in ["pending", "running", "waiting_approval"]:
            s, tid, aid = self.make()
            self.tamper(s, "UPDATE tasks SET status=? WHERE id=?", (st, tid))
            self.assertEqual(s.consume_approval(aid).status,
                             ApprovalStatus.CONSUMED)

    def test_tarefa_inexistente_falha_fechado(self):
        s, tid, aid = self.make()
        self.tamper(s, "UPDATE approvals SET task_id=9999 WHERE id=?", (aid,))
        with self.assertRaises(KeyError):
            s.consume_approval(aid)
        self.assertEqual(s.get_approval(aid).status, ApprovalStatus.APPROVED)

    def test_coerencia_temporal_falha_fechado(self):
        now = datetime.now(UTC)
        casos = [
            ("decided_at futuro 9999",
             "UPDATE approvals SET decided_at='9999-01-01T00:00:00+00:00' WHERE id=?"),
            ("decided_at antes de created_at",
             "UPDATE approvals SET decided_at='2000-01-01T00:00:00+00:00' WHERE id=?"),
            ("created_at futuro, decided agora",
             "UPDATE approvals SET created_at='9999-01-01T00:00:00+00:00' WHERE id=?"),
            ("expires_at 9999 alem do teto de 30 dias do pedido",
             "UPDATE approvals SET expires_at='9999-01-01T00:00:00+00:00' WHERE id=?"),
        ]
        for nome, sql in casos:
            s, tid, aid = self.make()
            self.tamper(s, sql, (aid,))
            with self.assertRaises(ValueError) as cm:
                s.consume_approval(aid)
            self.assertNotIsInstance(cm.exception, ApprovalUnavailableError, nome)
            self.assertEqual(s.get_approval(aid).status,
                             ApprovalStatus.APPROVED, nome)
        # expires antes de decided (ambos passados, created coerente)
        s, tid, aid = self.make()
        self.tamper(s, "UPDATE approvals SET created_at=?,decided_at=?,"
                       "expires_at=? WHERE id=?",
                    ((now - timedelta(hours=2)).isoformat(),
                     (now - timedelta(minutes=30)).isoformat(),
                     (now - timedelta(hours=1)).isoformat(), aid))
        with self.assertRaises(ValueError) as cm:
            s.consume_approval(aid)
        self.assertNotIsInstance(cm.exception, ApprovalUnavailableError)

    def test_tolerancia_relogio_5min(self):
        now = datetime.now(UTC)
        s, tid, aid = self.make()  # decided +4 min: dentro da tolerancia
        self.tamper(s, "UPDATE approvals SET decided_at=? WHERE id=?",
                    ((now + timedelta(minutes=4)).isoformat(), aid))
        self.assertEqual(s.consume_approval(aid).status, ApprovalStatus.CONSUMED)
        s, tid, aid = self.make()  # decided +6 min: fora
        self.tamper(s, "UPDATE approvals SET decided_at=? WHERE id=?",
                    ((now + timedelta(minutes=6)).isoformat(), aid))
        with self.assertRaises(ValueError):
            s.consume_approval(aid)

    def test_expiracao_fronteira_e_status(self):
        now = datetime.now(UTC)
        s, tid, aid = self.make()
        self.tamper(s, "UPDATE approvals SET expires_at=? WHERE id=?",
                    ((now + timedelta(seconds=30)).isoformat(), aid))
        self.assertEqual(s.consume_approval(aid).status, ApprovalStatus.CONSUMED)
        s, tid, aid = self.make()
        self.tamper(s, "UPDATE approvals SET expires_at=? WHERE id=?",
                    ((now - timedelta(seconds=1)).isoformat(), aid))
        with self.assertRaises(ApprovalUnavailableError):
            s.consume_approval(aid)
        self.assertEqual(s.get_approval(aid).status, ApprovalStatus.APPROVED)
        for st in ["pending", "rejected", "expired", "consumed"]:
            s, tid, aid = self.make()
            if st == "pending":
                self.tamper(s, "UPDATE approvals SET status='pending',"
                               "decided_by='',decided_at=NULL WHERE id=?", (aid,))
            elif st == "rejected":
                self.tamper(s, "UPDATE approvals SET status='rejected',"
                               "reason='motivo' WHERE id=?", (aid,))
            else:
                self.tamper(s, "UPDATE approvals SET status=? WHERE id=?",
                            (st, aid))
            with self.assertRaises(ApprovalUnavailableError):
                s.consume_approval(aid)

    def test_linha_invalida_nao_muta(self):
        for sql in ["UPDATE approvals SET decided_by='' WHERE id=?",
                    "UPDATE approvals SET expires_at='9999-lixo' WHERE id=?",
                    "UPDATE approvals SET payload_hash='lixo' WHERE id=?"]:
            s, tid, aid = self.make()
            self.tamper(s, sql, (aid,))
            with self.assertRaises(ValueError):
                s.consume_approval(aid)
            row = s.db.execute("SELECT status FROM approvals WHERE id=?",
                               (aid,)).fetchone()
            self.assertEqual(row[0], "approved")

    def test_transacao_externa_participa_sem_commit_proprio(self):
        s, tid, aid = self.make()
        s.db.execute("BEGIN IMMEDIATE")
        s.db.execute("UPDATE tasks SET title='externo' WHERE id=?", (tid,))
        self.assertEqual(s.consume_approval(aid).status, ApprovalStatus.CONSUMED)
        self.assertTrue(s.db.in_transaction)  # nao commitou a tx do chamador
        s.db.execute("ROLLBACK")
        self.assertEqual(s.get_approval(aid).status, ApprovalStatus.APPROVED)
        self.assertEqual(s.get_task(tid).title, "T")
        self.assertEqual(s.consume_approval(aid).status, ApprovalStatus.CONSUMED)


if __name__ == "__main__":
    unittest.main()
