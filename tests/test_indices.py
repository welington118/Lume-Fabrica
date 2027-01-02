"""Indices adulterados (sonda indices 2026-12-31): base 32/42,
10 achados -- DESC em unico nomeado/autoindex UNIQUE/PK
(projects/agents/deps) abria com scan por indice invertido e
unico de idempotency_key duplicado (auto+named, dois named em
reports) abria fora do inventario que qualquer caminho legitimo
cria. Ordem trocada/composto, expressao lower(k), parcial WHERE,
collation RTRIM/NOCASE no indice, unico ausente com duplicata e
indice extra ja eram recusados. Correcao: chave de indice so
coluna real ASC COLLATE BINARY e inventario exato por tabela
(PK=1, tasks/reports 0-1 com 0 migrando, events/approvals=0);
recusa DatabaseError sem mutacao. ASC/BINARY explicitos, unico
nomeado de migracao e legado migravel seguem abrindo."""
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
NOW = "2026-01-01T00:00:00+00:00"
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
REPORTS = [
    ("id", "INTEGER PRIMARY KEY AUTOINCREMENT"),
    ("project_id", "TEXT NOT NULL"), ("title", "TEXT NOT NULL"),
    ("body", "TEXT NOT NULL"), ("created_at", "TEXT NOT NULL"),
    ("idempotency_key", "TEXT UNIQUE")]
PROJECTS = [
    ("id", "TEXT PRIMARY KEY"), ("name", "TEXT NOT NULL"),
    ("repository", "TEXT NOT NULL"),
    ("authorized_branch", "TEXT NOT NULL"),
    ("local_path", "TEXT NOT NULL DEFAULT ''"),
    ("test_command", "TEXT NOT NULL DEFAULT ''"),
    ("build_command", "TEXT NOT NULL DEFAULT ''")]
DEPS = [
    ("task_id", "INTEGER NOT NULL REFERENCES tasks(id)"),
    ("depends_on", "INTEGER NOT NULL REFERENCES tasks(id)")]


class IndicesTest(unittest.TestCase):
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
                                kind="diagnose",
                                idempotency_key="k1")
        store.close()
        return db, tid

    def raw(self, db, sql, params=()):
        conn = sqlite3.connect(db)
        try:
            rows = conn.execute(sql, params).fetchall()
            conn.commit()
            return rows
        finally:
            conn.close()

    def rebuild(self, db, table, columns, alters=None, extra=""):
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
        conn.execute(f"INSERT INTO {table} ({names}) "
                     f"SELECT {names} FROM {table}_old")
        conn.execute(f"DROP TABLE {table}_old")
        conn.commit()
        conn.close()

    def assert_refused(self, db):
        before = hashlib.sha256(db.read_bytes()).hexdigest()
        with self.assertRaises(sqlite3.DatabaseError):
            Store(db)
        self.assertEqual(
            hashlib.sha256(db.read_bytes()).hexdigest(), before)

    def no_unique_tasks(self, db):
        self.rebuild(db, "tasks", TASKS,
                     {"idempotency_key": "TEXT"})

    def test_desc_recusado_sem_mutacao(self):
        db, _ = self.fresh()
        self.no_unique_tasks(db)
        self.raw(db, "CREATE UNIQUE INDEX "
                     "fabrica_tasks_idempotency_key "
                     "ON tasks(idempotency_key DESC)")
        self.assert_refused(db)

        db, _ = self.fresh()
        self.rebuild(db, "tasks", TASKS,
                     {"idempotency_key": "TEXT"},
                     extra=", UNIQUE(idempotency_key DESC)")
        self.assert_refused(db)

        db, _ = self.fresh()
        self.rebuild(db, "projects", PROJECTS,
                     {"id": "TEXT PRIMARY KEY DESC"})
        self.assert_refused(db)

        db, _ = self.fresh()
        self.rebuild(db, "task_dependencies", DEPS,
                     extra=", PRIMARY KEY (task_id, depends_on DESC)")
        self.assert_refused(db)

    def test_unico_duplicado_recusado_sem_mutacao(self):
        db, _ = self.fresh()
        self.raw(db, "CREATE UNIQUE INDEX "
                     "fabrica_tasks_idempotency_key "
                     "ON tasks(idempotency_key)")
        self.assert_refused(db)

        db, _ = self.fresh()
        self.rebuild(db, "reports", REPORTS,
                     {"idempotency_key": "TEXT"})
        self.raw(db, "CREATE UNIQUE INDEX reports_idempotency_key "
                     "ON reports(idempotency_key)")
        self.raw(db, "CREATE UNIQUE INDEX "
                     "fabrica_reports_idempotency_key "
                     "ON reports(idempotency_key)")
        self.assert_refused(db)

    def test_equivalentes_asc_binary_abrem(self):
        db, tid = self.fresh()
        self.no_unique_tasks(db)
        self.raw(db, "CREATE UNIQUE INDEX "
                     "fabrica_tasks_idempotency_key "
                     "ON tasks(idempotency_key COLLATE BINARY ASC)")
        store = Store(db)
        self.assertEqual(store.claim_next_task().id, tid)
        store.close()

        db, tid = self.fresh()
        self.rebuild(db, "tasks", TASKS,
                     {"idempotency_key": "TEXT"},
                     extra=", UNIQUE(idempotency_key ASC)")
        self.rebuild(db, "task_dependencies", DEPS,
                     extra=", PRIMARY KEY (task_id ASC, "
                           "depends_on ASC)")
        store = Store(db)
        self.assertEqual(store.claim_next_task().id, tid)
        store.close()

    def test_ausente_limpo_migra_duplicata_recusa(self):
        db, tid = self.fresh()
        self.no_unique_tasks(db)
        store = Store(db)
        self.assertEqual(store.claim_next_task().id, tid)
        store.close()
        names = [r[0] for r in self.raw(
            db, "SELECT name FROM pragma_index_list('tasks')")]
        self.assertEqual(names, ["fabrica_tasks_idempotency_key"])

        db, _ = self.fresh()
        self.no_unique_tasks(db)
        self.raw(db, "INSERT INTO tasks(project_id,agent_id,title,"
                     "kind,idempotency_key,created_at,updated_at) "
                     "VALUES('proj','security','dup','diagnose','k1',"
                     "?,?)", (NOW, NOW))
        self.assert_refused(db)

    def test_parcial_expressao_extra_recusados(self):
        for ddl in (
                "CREATE UNIQUE INDEX fabrica_tasks_idempotency_key "
                "ON tasks(idempotency_key) WHERE status='pending'",
                "CREATE UNIQUE INDEX fabrica_tasks_idempotency_key "
                "ON tasks(lower(idempotency_key))",
                "CREATE UNIQUE INDEX fabrica_tasks_idempotency_key "
                "ON tasks(idempotency_key COLLATE RTRIM)"):
            with self.subTest(ddl=ddl):
                db, _ = self.fresh()
                self.no_unique_tasks(db)
                self.raw(db, ddl)
                self.assert_refused(db)

        db, _ = self.fresh()
        self.raw(db, "CREATE UNIQUE INDEX idx_title ON tasks(title)")
        self.assert_refused(db)

    def test_legado_migravel_migra(self):
        db, tid = self.fresh()
        for stmt in ("ALTER TABLE tasks DROP COLUMN claim_generation",
                     "ALTER TABLE tasks DROP COLUMN next_attempt_at",
                     "PRAGMA user_version=0",
                     "PRAGMA application_id=0"):
            self.raw(db, stmt)
        conn = sqlite3.connect(db)
        conn.execute("PRAGMA journal_mode=DELETE")
        conn.close()
        store = Store(db)
        self.assertEqual(store.claim_next_task().id, tid)
        store.close()


if __name__ == "__main__":
    unittest.main()
