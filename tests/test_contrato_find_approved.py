import sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from lume_fabrica.models import Project
from lume_fabrica.store import Store

class FindApprovedTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory(); root = Path(self.d.name)
        self.s = Store(root / "f.db")
        self.s.add_project(Project(id="p", name="P", repository="welington118/Lume-Fabrica",
                                   authorized_branch="dev", local_path=str(root)))
        self.tid = self.s.create_task(project_id="p", agent_id="kotlin-java",
                                      title="T", kind="implement", max_attempts=2)
    def tearDown(self):
        self.s.close(); self.d.cleanup()
    def approved(self):
        aid = self.s.request_approval(self.tid, "execute", payload={"a": 1})
        self.s.decide_approval(aid, "approve", decided_by="W"); return aid
    def test_tipos_estritos(self):
        self.approved()
        for v in [True, "1", 1.0, None, 0, -1]:
            with self.assertRaises(ValueError): self.s.find_approved(v, "execute", {"a": 1})
        for a in [None, 123, " execute ", "", "a\nb", "a\x00b"]:
            with self.assertRaises(ValueError): self.s.find_approved(self.tid, a, {"a": 1})
    def test_consumida_entre_select_e_leitura_nao_retorna(self):
        aid = self.approved(); orig = self.s.get_approval; done = [False]
        def hook(i):
            if not done[0]:
                done[0] = True
                other = Store(Path(self.d.name) / "f.db")
                with other.db:
                    other.db.execute("UPDATE approvals SET status='consumed' WHERE id=?", (aid,))
                other.close()
            return orig(i)
        self.s.get_approval = hook
        self.assertIsNone(self.s.find_approved(self.tid, "execute", {"a": 1}))
    def clone_approved(self, aid):
        with self.s.db:
            cur = self.s.db.execute(
                "INSERT INTO approvals(task_id,action,payload_hash,status,decided_by,reason,retry_count,created_at,decided_at,expires_at) "
                "SELECT task_id,action,payload_hash,status,decided_by,reason,retry_count,created_at,decided_at,expires_at FROM approvals WHERE id=?", (aid,))
            return int(cur.lastrowid)
    def test_expirada_antiga_pula_para_valida(self):
        a1 = self.approved(); a2 = self.clone_approved(a1)
        with self.s.db:
            self.s.db.execute("UPDATE approvals SET expires_at='2000-01-01T00:00:00+00:00' WHERE id=?", (a1,))
        self.assertEqual(self.s.find_approved(self.tid, "execute", {"a": 1}).id, a2)
    def test_invalida_antiga_falha_fechado(self):
        a1 = self.approved(); self.clone_approved(a1)
        with self.s.db:
            self.s.db.execute("UPDATE approvals SET decided_by='' WHERE id=?", (a1,))
        with self.assertRaises(ValueError):
            self.s.find_approved(self.tid, "execute", {"a": 1})
    def test_payload_estrito_sem_colisao(self):
        aid = self.s.request_approval(self.tid, "execute", payload={"1": "a"})
        self.s.decide_approval(aid, "approve", decided_by="W")
        with self.assertRaises(ValueError):
            self.s.find_approved(self.tid, "execute", {1: "a"})
        self.assertEqual(self.s.find_approved(self.tid, "execute", {"1": "a"}).id, aid)
if __name__ == "__main__":
    unittest.main()
