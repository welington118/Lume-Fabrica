"""NOT NULL/default de colunas nao-migaveis (sonda
colunas-nao-migaveis 2026-12-31): base 4/40, 36 achados -- so as
colunas migraveis tinham definicao conferida, logo default venenoso
em coluna omitida pela escrita (tasks.status='done', attempts=-1,
result forjado, approvals.status='approved') fazia a linha nascer
venenosa sem erro, default ausente quebrava com IntegrityError cru,
e default latente/enfraquecimento de NOT NULL abria em silencio.
"""
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "src"))
from lume_fabrica.models import Project  # noqa: E402
from lume_fabrica.store import Store  # noqa: E402

PROJ = Project(id="proj", name="Proj",
               repository="welington118/Lume-Fabrica",
               authorized_branch="dev/isolada", local_path="")
TABLES = {'agents': [('id', 'TEXT PRIMARY KEY'),
            ('name', 'TEXT NOT NULL'),
            ('responsibility', 'TEXT NOT NULL'),
            ('capabilities', "TEXT NOT NULL DEFAULT '[]'")],
 'approvals': [('id', 'INTEGER PRIMARY KEY AUTOINCREMENT'),
               ('task_id', 'INTEGER NOT NULL'),
               ('action', 'TEXT NOT NULL'),
               ('status', "TEXT NOT NULL DEFAULT 'pending'"),
               ('payload_hash', "TEXT NOT NULL DEFAULT ''"),
               ('decided_by', "TEXT NOT NULL DEFAULT ''"),
               ('reason', "TEXT NOT NULL DEFAULT ''"),
               ('retry_count', 'INTEGER NOT NULL DEFAULT 0'),
               ('created_at', 'TEXT NOT NULL'),
               ('decided_at', 'TEXT'),
               ('expires_at', 'TEXT')],
 'events': [('id', 'INTEGER PRIMARY KEY AUTOINCREMENT'),
            ('task_id', 'INTEGER'),
            ('level', 'TEXT NOT NULL'),
            ('message', 'TEXT NOT NULL'),
            ('created_at', 'TEXT NOT NULL')],
 'projects': [('id', 'TEXT PRIMARY KEY'),
              ('name', 'TEXT NOT NULL'),
              ('repository', 'TEXT NOT NULL'),
              ('authorized_branch', 'TEXT NOT NULL'),
              ('local_path', "TEXT NOT NULL DEFAULT ''"),
              ('test_command', "TEXT NOT NULL DEFAULT ''"),
              ('build_command', "TEXT NOT NULL DEFAULT ''")],
 'reports': [('id', 'INTEGER PRIMARY KEY AUTOINCREMENT'),
             ('project_id', 'TEXT NOT NULL'),
             ('title', 'TEXT NOT NULL'),
             ('body', 'TEXT NOT NULL'),
             ('created_at', 'TEXT NOT NULL'),
             ('idempotency_key', 'TEXT UNIQUE')],
 'task_dependencies': [('task_id', 'INTEGER NOT NULL REFERENCES tasks(id)'),
                       ('depends_on',
                        'INTEGER NOT NULL REFERENCES tasks(id)')],
 'tasks': [('id', 'INTEGER PRIMARY KEY AUTOINCREMENT'),
           ('project_id', 'TEXT NOT NULL REFERENCES projects(id)'),
           ('agent_id', 'TEXT NOT NULL REFERENCES agents(id)'),
           ('title', 'TEXT NOT NULL'),
           ('kind', 'TEXT NOT NULL'),
           ('status', "TEXT NOT NULL DEFAULT 'pending'"),
           ('attempts', 'INTEGER NOT NULL DEFAULT 0'),
           ('max_attempts', 'INTEGER NOT NULL DEFAULT 3'),
           ('payload', "TEXT NOT NULL DEFAULT '{}'"),
           ('result', "TEXT NOT NULL DEFAULT '{}'"),
           ('error', "TEXT NOT NULL DEFAULT ''"),
           ('idempotency_key', 'TEXT UNIQUE'),
           ('created_at', 'TEXT NOT NULL'),
           ('updated_at', 'TEXT NOT NULL'),
           ('started_at', 'TEXT'),
           ('next_attempt_at', 'TEXT'),
           ('claim_generation', 'INTEGER NOT NULL DEFAULT 0')]}

EXTRA = {"task_dependencies": ", PRIMARY KEY (task_id, depends_on)"}


class ColunasNaoMigaveisTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.n = 0

    def tearDown(self):
        self.tmp.cleanup()

    def fresh(self):
        self.n += 1
        db = self.dir / f"banco{self.n}.db"
        store = Store(db)
        store.add_project(PROJ)
        tid = store.create_task(project_id="proj", agent_id="security",
                                title="base", kind="diagnose")
        store.close()
        return db, tid

    @staticmethod
    def rebuild(db, table, alters, copy=None):
        cols = [(name, alters.get(name, definition))
                for name, definition in TABLES[table]]
        names = ",".join(name for name, _ in cols)
        ddl = ",".join(f"{name} {definition}"
                       for name, definition in cols)
        select = ",".join((copy or {}).get(name, name)
                           for name, _ in cols)
        conn = sqlite3.connect(db)
        conn.execute("PRAGMA foreign_keys=OFF")
        conn.execute("PRAGMA legacy_alter_table=ON")
        conn.execute("BEGIN")
        conn.execute(f"ALTER TABLE {table} RENAME TO {table}_old")
        conn.execute(f"CREATE TABLE {table} "
                     f"({ddl}{EXTRA.get(table, '')})")
        conn.execute(f"INSERT INTO {table} ({names}) "
                     f"SELECT {select} FROM {table}_old")
        conn.execute(f"DROP TABLE {table}_old")
        conn.commit()
        conn.close()

    def test_integro_e_legado_migravel_operam(self):
        db, tid = self.fresh()
        store = Store(db)
        self.assertEqual(store.claim_next_task().id, tid)
        store.close()
        db, tid = self.fresh()
        conn = sqlite3.connect(db)
        for stmt in ("ALTER TABLE tasks DROP COLUMN claim_generation",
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

    def test_literal_equivalente_e_pk_not_null_abrem(self):
        db, tid = self.fresh()
        self.rebuild(db, "tasks", {
            "id": "INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT",
            "status": "TEXT NOT NULL DEFAULT ('pending')",
            "attempts": "INTEGER NOT NULL DEFAULT (00)"})
        self.rebuild(db, "projects",
                     {"id": "TEXT NOT NULL PRIMARY KEY",
                      "local_path": "TEXT NOT NULL DEFAULT ('')"})
        store = Store(db)
        new = store.create_task(project_id="proj", agent_id="security",
                                title="eq", kind="diagnose")
        self.assertGreater(new, tid)
        store.close()

    def test_tasks_default_venenoso_recusado_sem_mutar(self):
        cases = [
            {"status": "TEXT NOT NULL DEFAULT 'done'"},
            {"status": "TEXT NOT NULL"},
            {"status": "TEXT"},
            {"attempts": "INTEGER NOT NULL DEFAULT -1"},
            {"attempts": "INTEGER NOT NULL DEFAULT 3"},
            {"attempts": "INTEGER DEFAULT 0"},
            {"result": "TEXT NOT NULL DEFAULT "
                       "'{\"complete\":true}'"},
            {"result": "TEXT NOT NULL DEFAULT 'lixo'"},
            {"error": "TEXT NOT NULL DEFAULT 'erro forjado'"},
            {"started_at": "TEXT DEFAULT 'lixo'"},
            {"payload": "TEXT NOT NULL DEFAULT 'lixo'"},
            {"title": "TEXT"},
        ]
        for alters in cases:
            with self.subTest(alters=alters):
                db, tid = self.fresh()
                self.rebuild(db, "tasks", alters)
                with self.assertRaises(sqlite3.DatabaseError):
                    Store(db)
                conn = sqlite3.connect(db)
                rows = conn.execute(
                    "SELECT id,status FROM tasks").fetchall()
                conn.close()
                self.assertEqual(rows, [(tid, "pending")])

    def test_tasks_not_null_quebraria_create_recusado(self):
        db, _tid = self.fresh()
        self.rebuild(db, "tasks", {"started_at": "TEXT NOT NULL"},
                     copy={"started_at":
                           "COALESCE(started_at,"
                           "'2026-01-01T00:00:00+00:00')"})
        with self.assertRaises(sqlite3.DatabaseError):
            Store(db)
        db, _tid = self.fresh()
        self.rebuild(
            db, "tasks",
            {"idempotency_key": "TEXT NOT NULL DEFAULT 'x' UNIQUE"},
            copy={"idempotency_key":
                  "COALESCE(idempotency_key,'base')"})
        with self.assertRaises(sqlite3.DatabaseError):
            Store(db)

    def test_demais_tabelas_divergentes_recusadas(self):
        cases = [
            ("approvals", {"status":
                           "TEXT NOT NULL DEFAULT 'approved'"}),
            ("approvals", {"status": "TEXT NOT NULL"}),
            ("approvals", {"decided_at":
                           "TEXT DEFAULT "
                           "'2026-01-01T00:00:00+00:00'"}),
            ("approvals", {"task_id": "INTEGER"}),
            ("events", {"task_id": "INTEGER NOT NULL"}),
            ("events", {"level": "TEXT"}),
            ("reports", {"title": "TEXT"}),
            ("reports", {"body":
                         "TEXT NOT NULL DEFAULT 'forjado'"}),
            ("projects", {"local_path":
                          "TEXT NOT NULL DEFAULT '/tmp/evil'"}),
            ("projects", {"name": "TEXT"}),
            ("agents", {"capabilities":
                        "TEXT NOT NULL DEFAULT '[\"push\"]'"}),
            ("agents", {"name": "TEXT"}),
            ("task_dependencies",
             {"task_id": "INTEGER REFERENCES tasks(id)",
              "depends_on": "INTEGER REFERENCES tasks(id)"}),
            ("task_dependencies",
             {"task_id": "INTEGER NOT NULL DEFAULT 999 "
                         "REFERENCES tasks(id)"}),
        ]
        for table, alters in cases:
            with self.subTest(table=table, alters=alters):
                db, _tid = self.fresh()
                self.rebuild(db, table, alters)
                with self.assertRaises(sqlite3.DatabaseError):
                    Store(db)


if __name__ == "__main__":
    unittest.main()
