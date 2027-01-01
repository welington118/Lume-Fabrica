"""Contrato get_approval/get_task: id estrito e texto gravado sem controle."""
import sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from lume_fabrica.models import ApprovalStatus, Project, TaskStatus
from lume_fabrica.store import Store


class GetApprovalTaskTest(unittest.TestCase):
    def make(self):
        d = tempfile.TemporaryDirectory(); root = Path(d.name)
        s = Store(root / "f.db")
        s.add_project(Project(id="p", name="P", repository="welington118/Lume-Fabrica",
                              authorized_branch="dev", local_path=str(root)))
        tid = s.create_task(project_id="p", agent_id="kotlin-java", title="T",
                            kind="implement", max_attempts=2)
        aid = s.request_approval(tid, "execute", payload={"a": 1},
                                 expires_in_minutes=60)
        s.decide_approval(aid, "approve", decided_by="W")
        self.addCleanup(d.cleanup); self.addCleanup(s.close)
        return s, tid, aid

    def tamper(self, s, sql, params):
        with s.db:
            s.db.execute(sql, params)

    def test_id_estrito_nos_dois_get(self):
        s, tid, aid = self.make()
        for v in [True, "1", 1.0, None, 0, -1, 2**63, b"1"]:
            with self.assertRaises(ValueError):
                s.get_task(v)
            with self.assertRaises(ValueError):
                s.get_approval(v)
        # leitura valida e ausente (int positivo) nao mudam
        self.assertEqual(s.get_task(tid).status, TaskStatus.PENDING)
        self.assertEqual(s.get_approval(aid).status, ApprovalStatus.APPROVED)
        with self.assertRaises(KeyError):
            s.get_task(9999)
        with self.assertRaises(KeyError):
            s.get_approval(9999)

    def test_title_e_action_com_controle_falham_fechado(self):
        for valor in ["T\x00X", "T\nX", "T\tX", "T\x7fX"]:
            s, tid, aid = self.make()
            self.tamper(s, "UPDATE tasks SET title=? WHERE id=?", (valor, tid))
            with self.assertRaises(ValueError):
                s.get_task(tid)
        for valor in ["exe\x00cute", "exe\tcute", "exe\ncute"]:
            s, tid, aid = self.make()
            self.tamper(s, "UPDATE approvals SET action=? WHERE id=?", (valor, aid))
            with self.assertRaises(ValueError):
                s.get_approval(aid)

    def test_registro_invalido_continua_falha_fechada(self):
        s, tid, aid = self.make()
        self.tamper(s, "UPDATE approvals SET retry_count=99 WHERE id=?", (aid,))
        with self.assertRaises(ValueError):
            s.get_approval(aid)
        s, tid, aid = self.make()
        self.tamper(s, "UPDATE tasks SET status='pronto' WHERE id=?", (tid,))
        with self.assertRaises(ValueError):
            s.get_task(tid)

    def test_orfa_e_terminal_seguem_legiveis_gate_e_o_consume(self):
        # get e leitura pura: orfa/terminal/incoerencia temporal sao
        # recusados nos gates (consume/find), nao escondidos na leitura.
        s, tid, aid = self.make()
        self.tamper(s, "UPDATE approvals SET task_id=9999 WHERE id=?", (aid,))
        self.assertEqual(s.get_approval(aid).status, ApprovalStatus.APPROVED)
        s, tid, aid = self.make()
        self.tamper(s, "UPDATE tasks SET status='done' WHERE id=?", (tid,))
        self.assertEqual(s.get_task(tid).status, TaskStatus.DONE)


if __name__ == "__main__":
    unittest.main()
