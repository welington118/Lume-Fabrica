"""Tarefa/aprovação gravadas inválidas falham fechado na leitura.

Mesmo princípio de test_projeto_gravado_invalido: banco antigo/adulterado
não pode voltar a circular como válido. Valores só fictícios.
"""
import pathlib
import tempfile
import unittest

from lume_fabrica.agents import AGENTS
from lume_fabrica.models import Project
from lume_fabrica.store import Store


class GravadasInvalidasTest(unittest.TestCase):
    def setUp(self):
        self.store = Store(pathlib.Path(tempfile.mkdtemp()) / "x.db")
        self.store.add_project(Project("p1", "P", "dono/repo", "dev/x"))
        self.tid = self.store.create_task(
            project_id="p1", agent_id=AGENTS[0].id, title="T", kind="build")

    def tearDown(self):
        self.store.close()

    def _tamper_task(self, sql, params=()):
        self.store.db.execute(sql, params + (self.tid,))
        self.store.db.commit()

    def test_tarefa_gravada_invalida_recusada(self):
        casos = [
            "UPDATE tasks SET payload='[1,2]' WHERE id=?",
            "UPDATE tasks SET payload='{\"x\": NaN}' WHERE id=?",
            "UPDATE tasks SET payload='{\"x\":1,\"x\":2}' WHERE id=?",
            "UPDATE tasks SET result='\"texto\"' WHERE id=?",
            "UPDATE tasks SET attempts=-1 WHERE id=?",
            "UPDATE tasks SET attempts=99 WHERE id=?",
            "UPDATE tasks SET max_attempts=99999 WHERE id=?",
            "UPDATE tasks SET next_attempt_at='lixo' WHERE id=?",
            "UPDATE tasks SET next_attempt_at='2999-01-01' WHERE id=?",
            "UPDATE tasks SET status='voando' WHERE id=?",
            "UPDATE tasks SET kind='Build!' WHERE id=?",
            "UPDATE tasks SET title='' WHERE id=?",
        ]
        for sql in casos:
            with self.subTest(sql=sql):
                # restaura base válida antes de cada adulteração
                self.store.db.execute(
                    "UPDATE tasks SET payload='{}', result='{}', attempts=0,"
                    " max_attempts=3, next_attempt_at=NULL, status='pending',"
                    " kind='build', title='T' WHERE id=?", (self.tid,))
                self.store.db.commit()
                self._tamper_task(sql)
                with self.assertRaisesRegex(ValueError, "Tarefa gravada inválida"):
                    self.store.get_task(self.tid)

    def test_tarefa_valida_continua_lendo(self):
        task = self.store.get_task(self.tid)
        self.assertEqual(task.title, "T")
        self.assertEqual(task.payload, {})

    def test_aprovacao_aprovada_sem_decisor_recusada(self):
        aid = self.store.request_approval(self.tid, "push")
        self.store.db.execute(
            "UPDATE approvals SET status='approved', decided_by='',"
            " decided_at=NULL, expires_at='9999-lixo' WHERE id=?", (aid,))
        self.store.db.commit()
        with self.assertRaisesRegex(ValueError, "Aprovação gravada inválida"):
            self.store.get_approval(aid)
        # E não vaza como autorização utilizável.
        with self.assertRaisesRegex(ValueError, "Aprovação gravada inválida"):
            self.store.find_approved(self.tid, "push")

    def test_aprovacao_gravada_invalida_recusada(self):
        aid = self.store.request_approval(self.tid, "push")
        casos = [
            "UPDATE approvals SET retry_count=-9 WHERE id=?",
            "UPDATE approvals SET payload_hash='xyz' WHERE id=?",
            "UPDATE approvals SET expires_at='9999-lixo' WHERE id=?",
            "UPDATE approvals SET status='voando' WHERE id=?",
            "UPDATE approvals SET decided_by='alguem' WHERE id=?",
        ]
        for sql in casos:
            with self.subTest(sql=sql):
                self.store.db.execute(
                    "UPDATE approvals SET status='pending', retry_count=0,"
                    " decided_by='', decided_at=NULL, expires_at=NULL,"
                    " payload_hash=? WHERE id=?",
                    (Store.payload_hash(None), aid))
                self.store.db.commit()
                self.store.db.execute(sql, (aid,))
                self.store.db.commit()
                with self.assertRaisesRegex(
                        ValueError, "Aprovação gravada inválida"):
                    self.store.get_approval(aid)

    def test_fluxo_normal_aprovacao_intacto(self):
        aid = self.store.request_approval(self.tid, "push")
        decided = self.store.decide_approval(
            aid, "approve", decided_by="Welington")
        self.assertEqual(decided.status.value, "approved")
        found = self.store.find_approved(self.tid, "push")
        self.assertIsNotNone(found)
        self.assertEqual(found.id, aid)

    def test_escrita_sem_nan(self):
        with self.assertRaisesRegex(ValueError, "não serializável"):
            self.store.create_task(
                project_id="p1", agent_id=AGENTS[0].id, title="N",
                kind="build", payload={"x": float("nan")})
        with self.assertRaisesRegex(ValueError, "não serializável"):
            Store.payload_hash({"x": float("inf")})


if __name__ == "__main__":
    unittest.main()
