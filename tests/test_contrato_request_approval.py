"""Contrato request_approval: concorrencia, expiracao, supersessao, hash."""
import tempfile
import threading
import unittest
from pathlib import Path

from lume_fabrica.models import Project
from lume_fabrica.store import Store


class RequestApprovalTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.db = Path(self.dir.name) / "f.db"
        self.store = Store(self.db)
        self.addCleanup(self.store.close)
        self.store.add_project(Project(
            id="p", name="P", repository="welington118/Lume-Fabrica",
            authorized_branch="dev", local_path=self.dir.name))
        self.tid = self.store.create_task(
            project_id="p", agent_id="kotlin-java", title="T",
            kind="implement", max_attempts=2)

    def statuses(self):
        return [(r["id"], r["status"]) for r in self.store.db.execute(
            "SELECT id,status FROM approvals ORDER BY id")]

    def test_identicos_concorrentes_um_so_pendente(self):
        self.store.close()
        ids = []
        def worker():
            st = Store(self.db)
            try:
                ids.append(st.request_approval(
                    self.tid, "execute", payload={"a": 1}))
            finally:
                st.close()
        ts = [threading.Thread(target=worker) for _ in range(8)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.store = Store(self.db)
        self.assertEqual(len(set(ids)), 1)
        self.assertEqual(len(self.statuses()), 1)

    def test_pendente_expirada_nao_reusada(self):
        aid = self.store.request_approval(
            self.tid, "execute", payload={"a": 1}, expires_in_minutes=60)
        with self.store.db:
            self.store.db.execute(
                "UPDATE approvals SET expires_at='2000-01-01T00:00:00+00:00' "
                "WHERE id=?", (aid,))
        novo = self.store.request_approval(
            self.tid, "execute", payload={"a": 1}, expires_in_minutes=60)
        self.assertNotEqual(novo, aid)
        self.assertEqual(self.statuses(), [(aid, "expired"), (novo, "pending")])
        with self.assertRaises(ValueError):
            self.store.request_approval(
                self.tid, "execute", payload={"a": 1}, expires_in_minutes=0)

    def test_aprovada_nao_consumida_nao_gera_segunda_pendente(self):
        aid = self.store.request_approval(self.tid, "execute", payload={"a": 1})
        self.store.decide_approval(aid, "approve", decided_by="Welington")
        self.assertEqual(
            self.store.request_approval(self.tid, "execute", payload={"a": 1}),
            aid)
        self.assertEqual(self.statuses(), [(aid, "approved")])

    def test_payload_diferente_supersede_pendente_antiga(self):
        a1 = self.store.request_approval(self.tid, "execute", payload={"a": 1})
        outra = self.store.request_approval(self.tid, "publish", payload={"a": 1})
        a2 = self.store.request_approval(self.tid, "execute", payload={"a": 2})
        self.assertEqual(self.statuses(),
                         [(a1, "expired"), (outra, "pending"), (a2, "pending")])

    def test_tipos_e_action_com_controle_recusados(self):
        for bad in (True, "1", 1.0, None):
            with self.assertRaises(ValueError):
                self.store.request_approval(bad, "execute")
        for bad in ("a\x00b", "a\tb", "a\nb"):
            with self.assertRaises(ValueError):
                self.store.request_approval(self.tid, bad)
        self.assertEqual(self.statuses(), [])

    def test_payload_hash_sem_colisao_de_chave(self):
        for bad in ({1: "a"}, {True: 1}, {"a": (1, 2)}, {"a": {"b": {1: 2}}}):
            with self.assertRaises(ValueError):
                Store.payload_hash(bad)
        with self.assertRaises(ValueError):
            Store.payload_hash({"a": "x" * 70_000})

    def test_retry_anterior_adulterado_falha_fechado(self):
        aid = self.store.request_approval(self.tid, "execute", payload={"a": 1})
        self.store.decide_approval(aid, "approve", decided_by="Welington")
        with self.store.db:
            self.store.db.execute(
                "UPDATE approvals SET retry_count=99 WHERE id=?", (aid,))
        # Aprovada valida retorna sem herdar; consumida, novo pedido recusa.
        with self.store.db:
            self.store.db.execute(
                "UPDATE approvals SET status='consumed' WHERE id=?", (aid,))
        with self.assertRaises(ValueError):
            self.store.request_approval(self.tid, "execute", payload={"a": 1})
        self.assertEqual(len(self.statuses()), 1)


if __name__ == "__main__":
    unittest.main()
