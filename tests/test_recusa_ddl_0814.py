"""Recusa DDL/default (sonda recusa-ddl 2026-12-31): base 107/124.

Achados: (1) DEFAULT 1e999 (float nao-finito) vazava OverflowError
cru na abertura em vez de DatabaseError; digito Unicode no DEFAULT
canonizava via int() do Python (identificador no SQLite, nao
numero). (2) CHECK/WITHOUT ROWID/AUTOINCREMENT eram buscados no DDL
cru: AUTOINCREMENT so em comentario ou nome de constraint citado
abria sem AUTOINCREMENT (id reutilizado apos delete) e comentario
legitimo citando CHECK/WITHOUT ROWID recusava. Correcao: numero so
ASCII do SQLite e nao-finito = expressao divergente; palavra-chave
so fora de literal/comentario/nome citado, AUTOINCREMENT so na
posicao PRIMARY KEY ... AUTOINCREMENT. Equivalente legitimo abre;
divergente recusa DatabaseError sem mutacao.
"""
import hashlib
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "src"))
from lume_fabrica.models import Project  # noqa: E402
from lume_fabrica.store import Store, _canonical_default  # noqa: E402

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


class RecusaDdlTest(unittest.TestCase):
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
        store.create_task(project_id="proj", agent_id="security",
                          title="base", kind="diagnose")
        store.close()
        return db

    def rebuild(self, db, alters):
        cols = [(n, alters.get(n, d)) for n, d in TASKS]
        names = ",".join(n for n, _ in cols)
        ddl = ",".join(f"{n} {d}" for n, d in cols)
        conn = sqlite3.connect(db)
        conn.execute("PRAGMA foreign_keys=OFF")
        conn.execute("PRAGMA legacy_alter_table=ON")
        conn.execute("BEGIN")
        conn.execute("ALTER TABLE tasks RENAME TO tasks_old")
        conn.execute(f"CREATE TABLE tasks ({ddl})")
        conn.execute(f"INSERT INTO tasks ({names}) "
                     f"SELECT {names} FROM tasks_old")
        conn.execute("DROP TABLE tasks_old")
        conn.commit()
        conn.close()

    def assert_refused(self, db):
        before = hashlib.sha256(db.read_bytes()).hexdigest()
        with self.assertRaises(sqlite3.DatabaseError):
            Store(db)
        self.assertEqual(
            hashlib.sha256(db.read_bytes()).hexdigest(), before)

    def test_canonical_nao_finito_e_unicode_sem_excecao(self):
        for value in ("1e999", "-1e999", "inf", "nan", "9" * 5000,
                      "٣", "0b0", "1_0"):
            with self.subTest(value=value[:20]):
                self.assertNotEqual(_canonical_default(value),
                                    _canonical_default("0"))
                self.assertNotEqual(_canonical_default(value),
                                    _canonical_default("3"))
        for value, expected in (("0.0", "0"), ("(0)", "0"),
                                ("0x0", "0"), ("'pending'",
                                               "'pending'")):
            self.assertEqual(_canonical_default(value),
                             _canonical_default(expected))

    def test_default_nao_finito_recusado_sem_mutacao(self):
        for definition in ("INTEGER NOT NULL DEFAULT 1e999",
                           "INTEGER NOT NULL DEFAULT -1e999"):
            with self.subTest(definition=definition):
                db = self.fresh()
                self.rebuild(db, {"attempts": definition})
                self.assert_refused(db)

    def test_default_digito_unicode_recusado(self):
        db = self.fresh()
        self.rebuild(db, {"max_attempts":
                          "INTEGER NOT NULL DEFAULT ٣"})
        self.assert_refused(db)

    def test_autoincrement_so_em_comentario_ou_nome_recusa(self):
        for definition in (
                "INTEGER PRIMARY KEY /* AUTOINCREMENT */",
                'INTEGER CONSTRAINT "autoincrement" PRIMARY KEY',
                "INTEGER CONSTRAINT [autoincrement] PRIMARY KEY"):
            with self.subTest(definition=definition):
                db = self.fresh()
                self.rebuild(db, {"id": definition})
                self.assert_refused(db)

    def test_comentario_e_nome_citado_legitimos_abrem(self):
        for alters in (
                {"id": "INTEGER PRIMARY KEY AUTOINCREMENT "
                       "/* check ( without rowid */"},
                {"idempotency_key":
                 "TEXT CONSTRAINT [check (] UNIQUE"},
                {"idempotency_key":
                 "TEXT CONSTRAINT [without rowid] UNIQUE"},
                {"id": "INTEGER PRIMARY KEY ON CONFLICT ABORT "
                       "AUTOINCREMENT"},
                {"attempts": "INTEGER NOT NULL DEFAULT 0.0"},
                {"status": "TEXT NOT NULL DEFAULT ('pending')"}):
            with self.subTest(alters=alters):
                db = self.fresh()
                self.rebuild(db, alters)
                Store(db).close()


if __name__ == "__main__":
    unittest.main()
