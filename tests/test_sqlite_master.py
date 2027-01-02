"""sqlite_master adulterado (sonda sqlite-master 2026-12-31):
base 65/74, 9 achados -- ON CONFLICT divergente so no sql
(REPLACE na PK de projects/UNIQUE de tasks/PK composta de deps
sobrescrevia em duplicata crua, IGNORE no UNIQUE de reports
descartava duplicata em silencio, ROLLBACK na PK de agents),
STRICT so no sql (blob em TEXT virava IntegrityError cru),
CREATE TEMP TABLE no sql de tabela conhecida e sqlite_sequence
com colunas x,y ou name/seq tipados com NOT NULL/default abriam.
O resto ja era recusado sem mutacao pelo carregador de schema do
SQLite, pelo integrity_check (rootpage 0/negativo/texto/NULL/1/
alem do EOF/duplicado/trocado, inclusive events<->approvals sem
indice) e pela validacao existente (indice orfao, view/trigger
extras, entradas duplicadas, sql NULL/inteiro/blob, type/name/
tbl_name adulterados). Correcao: _ddl_clause_divergent recusa ON
CONFLICT != ABORT e STRICT; cabecalho do sql confere com a
entrada (CREATE TABLE nome( / CREATE UNIQUE INDEX nome ON
tabela(, autoindex com sql NULL); sqlite_sequence so na forma
interna exata (name,seq sem tipo/NOT NULL/default). Equivalentes
seguem abrindo: ON CONFLICT ABORT explicito, IF NOT EXISTS,
citacao/minusculas, comentario com as palavras, autoindex sql
NULL legitimo e unico nomeado de migracao."""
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


class SqliteMasterTest(unittest.TestCase):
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

    def tamper(self, db, sql, params=()):
        conn = sqlite3.connect(db)
        try:
            conn.execute("PRAGMA writable_schema=ON")
            conn.execute(sql, params)
            conn.commit()
            conn.execute("PRAGMA writable_schema=OFF")
        finally:
            conn.close()

    def edit_sql(self, db, name, old, new):
        sql = self.raw(db, "SELECT sql FROM sqlite_master "
                           "WHERE name=?", (name,))[0][0]
        self.assertIn(old, sql)
        self.tamper(db, "UPDATE sqlite_master SET sql=? WHERE name=?",
                    (sql.replace(old, new, 1), name))

    def assert_refused(self, db):
        before = hashlib.sha256(db.read_bytes()).hexdigest()
        with self.assertRaises(sqlite3.DatabaseError) as caught:
            Store(db)
        self.assertIs(type(caught.exception), sqlite3.DatabaseError)
        self.assertEqual(
            hashlib.sha256(db.read_bytes()).hexdigest(), before)

    def assert_opens(self, db):
        store = Store(db)
        try:
            self.assertEqual(store.get_project("proj").name, "Proj")
        finally:
            store.close()

    def test_on_conflict_divergente_recusado_sem_mutacao(self):
        for name, old, new in (
                ("projects", "id TEXT PRIMARY KEY",
                 "id TEXT PRIMARY KEY ON CONFLICT REPLACE"),
                ("tasks", "idempotency_key TEXT UNIQUE",
                 "idempotency_key TEXT UNIQUE ON CONFLICT REPLACE"),
                ("reports", "idempotency_key TEXT UNIQUE",
                 "idempotency_key TEXT UNIQUE ON CONFLICT IGNORE"),
                ("agents", "id TEXT PRIMARY KEY",
                 "id TEXT PRIMARY KEY ON CONFLICT ROLLBACK"),
                ("task_dependencies",
                 "PRIMARY KEY (task_id, depends_on)",
                 "PRIMARY KEY (task_id, depends_on) "
                 "ON CONFLICT REPLACE")):
            with self.subTest(tabela=name):
                db, _ = self.fresh()
                self.edit_sql(db, name, old, new)
                self.assert_refused(db)

    def test_strict_e_temp_no_sql_recusados_sem_mutacao(self):
        db, _ = self.fresh()
        self.tamper(db, "UPDATE sqlite_master SET sql=sql || ' STRICT' "
                        "WHERE name='projects'")
        self.assert_refused(db)

        db, _ = self.fresh()
        self.edit_sql(db, "projects", "CREATE TABLE projects",
                      "CREATE TEMP TABLE projects")
        self.assert_refused(db)

    def test_sqlite_sequence_divergente_recusada_sem_mutacao(self):
        for new in ("CREATE TABLE sqlite_sequence(x,y)",
                    "CREATE TABLE sqlite_sequence(name TEXT NOT NULL, "
                    "seq INTEGER NOT NULL DEFAULT 99)"):
            with self.subTest(sql=new):
                db, _ = self.fresh()
                self.edit_sql(
                    db, "sqlite_sequence",
                    "CREATE TABLE sqlite_sequence(name,seq)", new)
                self.assert_refused(db)

    def test_equivalentes_seguem_abrindo(self):
        db, _ = self.fresh()
        self.edit_sql(db, "projects", "id TEXT PRIMARY KEY",
                      "id TEXT PRIMARY KEY ON CONFLICT ABORT")
        self.assert_opens(db)

        db, _ = self.fresh()
        self.edit_sql(db, "projects", "CREATE TABLE projects",
                      "CREATE TABLE IF NOT EXISTS projects")
        self.assert_opens(db)

        db, _ = self.fresh()
        sql = self.raw(db, "SELECT sql FROM sqlite_master "
                           "WHERE name='projects'")[0][0]
        self.tamper(db, "UPDATE sqlite_master SET sql=? WHERE name=?",
                    ('create table "projects" (\n  '
                     + sql.split("(", 1)[1]
                     + " /* on conflict replace strict */", "projects"))
        self.assert_opens(db)

    def test_autoindex_sql_null_e_unico_nomeado_abrem(self):
        db, _ = self.fresh()
        rows = self.raw(db, "SELECT sql FROM sqlite_master "
                            "WHERE type='index'")
        self.assertTrue(rows)
        self.assertTrue(all(sql is None for (sql,) in rows))
        self.assert_opens(db)

    def test_rootpage_trocado_e_orfao_recusados_sem_mutacao(self):
        db, tid = self.fresh()
        self.raw(db, "INSERT INTO events(task_id,level,message,"
                     "created_at) VALUES(?,'info','evento',?)",
                 (tid, NOW))
        self.raw(db, "INSERT INTO approvals(task_id,action,created_at) "
                     "VALUES(?,'push',?)", (tid, NOW))
        pages = dict(self.raw(
            db, "SELECT name,rootpage FROM sqlite_master "
                "WHERE name IN ('events','approvals')"))
        self.tamper(db, "UPDATE sqlite_master SET rootpage=? "
                        "WHERE name='events'", (pages["approvals"],))
        self.tamper(db, "UPDATE sqlite_master SET rootpage=? "
                        "WHERE name='approvals'", (pages["events"],))
        self.assert_refused(db)

        db, _ = self.fresh()
        self.tamper(db, "INSERT INTO sqlite_master VALUES"
                        "('index','idx_orfao','fantasma',0,"
                        "'CREATE INDEX idx_orfao ON fantasma(x)')")
        self.assert_refused(db)

        db, _ = self.fresh()
        self.tamper(db, "UPDATE sqlite_master SET rootpage=0 "
                        "WHERE name='projects'")
        self.assert_refused(db)

    def test_sql_e_nomes_adulterados_recusados_sem_mutacao(self):
        for stmt in (
                "UPDATE sqlite_master SET sql=NULL WHERE name='tasks'",
                "UPDATE sqlite_master SET sql=123 WHERE name='projects'",
                "UPDATE sqlite_master SET type='foo' "
                "WHERE name='projects'",
                "UPDATE sqlite_master SET name='PROJECTS', "
                "tbl_name='PROJECTS' WHERE name='projects'",
                "UPDATE sqlite_master SET tbl_name='fantasma' "
                "WHERE name='projects'",
                "DELETE FROM sqlite_master "
                "WHERE name='sqlite_sequence'"):
            with self.subTest(stmt=stmt):
                db, _ = self.fresh()
                self.tamper(db, stmt)
                self.assert_refused(db)

    def test_view_trigger_extras_recusados_sem_mutacao(self):
        db, _ = self.fresh()
        self.raw(db, "CREATE VIEW v_tasks AS SELECT id FROM tasks")
        self.assert_refused(db)

        db, _ = self.fresh()
        self.raw(db, "CREATE TRIGGER trg AFTER INSERT ON tasks "
                     "BEGIN SELECT 1; END")
        self.assert_refused(db)


if __name__ == "__main__":
    unittest.main()
