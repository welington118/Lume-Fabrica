"""DDL residual COLLATE/FK (sonda ddl-residual 2026-12-31): base
5/40, 35 achados -- COLLATE NOCASE/RTRIM mudava igualdade/unicidade
sem mudar nome/tipo/PK/default (status 'PENDING' casava 'pending',
chave 'ABC' colidia com 'abc', get_project('PROJ') achava 'proj',
indice unico nomeado NOCASE idem) e FK ausente/extra/destino
errado/acao divergente/DEFERRABLE/MATCH/composta abria (tarefa orfa
reivindicava, dependencia fantasma era ignorada, CASCADE apagava
tarefa/aprovacao/aresta, FK errada quebrava escrita com
IntegrityError cru e destino sem unico vazava OperationalError cru
na abertura). Correcao: COLLATE so BINARY (explicito equivalente
aceito), FK exatas por tabela com NO ACTION, MATCH SIMPLE e NOT
DEFERRABLE equivalentes aceitos; recusa DatabaseError sem mutacao.
Fixtures legadas de outros testes foram corrigidas p/ incluir as
FK que o SCHEMA sempre declarou (justificativa no relatorio)."""
import hashlib
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "src"))
from lume_fabrica.models import Project  # noqa: E402
from lume_fabrica.store import Store  # noqa: E402

PROJ = Project(id="proj", name="Proj", repository="dono/repo",
               authorized_branch="dev/isolada", local_path="")
TASKS = [
    ("id", "INTEGER PRIMARY KEY AUTOINCREMENT"),
    ("project_id", "TEXT NOT NULL REFERENCES projects(id)"),
    ("agent_id", "TEXT NOT NULL REFERENCES agents(id)"),
    ("title", "TEXT NOT NULL"), ("kind", "TEXT NOT NULL"),
    ("status", "TEXT NOT NULL DEFAULT 'pending'"),
    ("attempts", "INTEGER NOT NULL DEFAULT 0"),
    ("max_attempts", "INTEGER NOT NULL DEFAULT 3"),
    ("payload", "TEXT NOT NULL DEFAULT '{}'"),
    ("result", "TEXT NOT NULL DEFAULT '{}'"),
    ("error", "TEXT NOT NULL DEFAULT ''"),
    ("idempotency_key", "TEXT UNIQUE"),
    ("created_at", "TEXT NOT NULL"), ("updated_at", "TEXT NOT NULL"),
    ("started_at", "TEXT"), ("next_attempt_at", "TEXT"),
    ("claim_generation", "INTEGER NOT NULL DEFAULT 0")]
APPROVALS = [
    ("id", "INTEGER PRIMARY KEY AUTOINCREMENT"),
    ("task_id", "INTEGER NOT NULL"), ("action", "TEXT NOT NULL"),
    ("status", "TEXT NOT NULL DEFAULT 'pending'"),
    ("payload_hash", "TEXT NOT NULL DEFAULT ''"),
    ("decided_by", "TEXT NOT NULL DEFAULT ''"),
    ("reason", "TEXT NOT NULL DEFAULT ''"),
    ("retry_count", "INTEGER NOT NULL DEFAULT 0"),
    ("created_at", "TEXT NOT NULL"), ("decided_at", "TEXT"),
    ("expires_at", "TEXT")]


class DdlResidualTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.counter = 0

    def tearDown(self):
        self.tmp.cleanup()

    def fresh(self):
        self.counter += 1
        db = self.root / f"db{self.counter}.db"
        store = Store(db)
        store.add_project(PROJ)
        tid = store.create_task(project_id="proj",
                                agent_id="security", title="base",
                                kind="diagnose")
        store.close()
        return db, tid

    def rebuild(self, db, table, columns, alters=None, copy=None,
                extra=""):
        cols = [(name, (alters or {}).get(name, definition))
                for name, definition in columns]
        names = ",".join(name for name, _ in cols)
        ddl = ",".join(f"{name} {definition}"
                       for name, definition in cols)
        conn = sqlite3.connect(db)
        conn.execute("PRAGMA foreign_keys=OFF")
        conn.execute("PRAGMA legacy_alter_table=ON")
        conn.execute("BEGIN")
        conn.execute(f"ALTER TABLE {table} RENAME TO {table}_old")
        conn.execute(f"CREATE TABLE {table} ({ddl}{extra})")
        select = ",".join((copy or {}).get(name, name)
                          for name, _ in cols)
        conn.execute(f"INSERT INTO {table} ({names}) "
                     f"SELECT {select} FROM {table}_old")
        conn.execute(f"DROP TABLE {table}_old")
        conn.commit()
        conn.close()

    def assert_refused(self, db):
        before = hashlib.sha256(db.read_bytes()).hexdigest()
        with self.assertRaises(sqlite3.DatabaseError):
            Store(db)
        self.assertEqual(
            hashlib.sha256(db.read_bytes()).hexdigest(), before)

    def test_collate_divergente_recusado_sem_mutacao(self):
        for definition in (
                "TEXT COLLATE NOCASE NOT NULL DEFAULT 'pending'",
                "TEXT COLLATE RTRIM NOT NULL DEFAULT 'pending'",
                'TEXT COLLATE "nocase" NOT NULL '
                "DEFAULT 'pending'"):
            with self.subTest(definition=definition):
                db, _tid = self.fresh()
                self.rebuild(db, "tasks", TASKS,
                             {"status": definition},
                             copy={"status": "'PENDING'"})
                self.assert_refused(db)

    def test_collate_binary_explicito_abre(self):
        db, tid = self.fresh()
        self.rebuild(db, "tasks", TASKS, {
            "status": "TEXT COLLATE BINARY NOT NULL "
                      "DEFAULT 'pending'",
            "idempotency_key": "TEXT COLLATE binary UNIQUE"})
        store = Store(db)
        self.assertEqual(store.claim_next_task().id, tid)
        store.close()

    def test_indice_unico_collate_nocase_recusado(self):
        db, _tid = self.fresh()
        self.rebuild(db, "tasks", TASKS,
                     {"idempotency_key": "TEXT"},
                     copy={"idempotency_key": "'ABC'"})
        conn = sqlite3.connect(db)
        conn.execute("CREATE UNIQUE INDEX "
                     "fabrica_tasks_idempotency_key ON "
                     "tasks(idempotency_key COLLATE NOCASE)")
        conn.commit()
        conn.close()
        self.assert_refused(db)

    def test_fk_ausente_extra_e_divergente_recusados(self):
        cases = [
            {"project_id": "TEXT NOT NULL",
             "agent_id": "TEXT NOT NULL"},
            {"project_id": "TEXT NOT NULL REFERENCES agents(id)"},
            {"project_id": "TEXT NOT NULL REFERENCES projects(name)"},
            {"project_id": "TEXT NOT NULL REFERENCES projects(id) "
                           "ON DELETE CASCADE"},
            {"agent_id": "TEXT NOT NULL REFERENCES agents(id) "
                         "ON UPDATE SET NULL"},
            {"project_id": "TEXT NOT NULL REFERENCES projects(id) "
                           "DEFERRABLE INITIALLY DEFERRED"},
            {"project_id": "TEXT NOT NULL REFERENCES projects(id) "
                           "MATCH FULL"},
        ]
        for alters in cases:
            with self.subTest(alters=alters):
                db, _tid = self.fresh()
                copy = {}
                if "agents(id)" in str(alters.get("project_id", "")):
                    copy = {"project_id": "'security'"}
                if "projects(name)" in str(
                        alters.get("project_id", "")):
                    copy = {"project_id": "'Proj'"}
                self.rebuild(db, "tasks", TASKS, alters, copy=copy)
                self.assert_refused(db)

    def test_fk_extra_em_approvals_recusada(self):
        db, _tid = self.fresh()
        self.rebuild(db, "approvals", APPROVALS, {
            "task_id": "INTEGER NOT NULL REFERENCES tasks(id) "
                       "ON DELETE CASCADE"})
        self.assert_refused(db)

    def test_fk_equivalente_abre(self):
        db, tid = self.fresh()
        self.rebuild(
            db, "tasks", TASKS,
            {"project_id": "TEXT NOT NULL REFERENCES projects "
                           "MATCH SIMPLE NOT DEFERRABLE "
                           "INITIALLY IMMEDIATE",
             "agent_id": "TEXT NOT NULL"},
            extra=", FOREIGN KEY(agent_id) REFERENCES agents(id)")
        store = Store(db)
        self.assertEqual(store.claim_next_task().id, tid)
        store.close()

    def test_legado_migravel_com_fk_migra(self):
        db, tid = self.fresh()
        conn = sqlite3.connect(db)
        for stmt in ("ALTER TABLE tasks DROP COLUMN "
                     "claim_generation",
                     "ALTER TABLE tasks DROP COLUMN next_attempt_at",
                     "PRAGMA user_version=0",
                     "PRAGMA application_id=0"):
            conn.execute(stmt)
        conn.commit()
        conn.execute("PRAGMA journal_mode=DELETE")
        conn.close()
        store = Store(db)
        self.assertEqual(store.claim_next_task().id, tid)
        store.close()


if __name__ == "__main__":
    unittest.main()
