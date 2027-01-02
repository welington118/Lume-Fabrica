"""Migracao claim_generation em banco legado/adulterado (sonda
migracao-geracao 2026-12-31): base 16/26, 10 achados -- definicao da
coluna so conferia nome/tipo/PK (nullable/default -5/'x'/teto/UNIQUE/
CHECK/GENERATED abriam e quebravam create/claim), indice com nome
permitido sobre a coluna errada abria sem o unico de idempotency_key
e geracao no teto int64 bloqueava a fila (overflow p/ REAL).
Downgrade com codigo pre-migracao real fica na sonda (fora da arvore).
"""
import json
import sqlite3
import subprocess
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
MAXI = 2**63 - 1
TASK_COLS = ("id,project_id,agent_id,title,kind,status,attempts,"
             "max_attempts,payload,result,error,idempotency_key,"
             "created_at,updated_at,started_at,next_attempt_at")


class MigracaoGeracaoTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.n = 0

    def tearDown(self):
        self.tmp.cleanup()

    def fresh(self, tasks=1):
        self.n += 1
        db = self.dir / f"banco{self.n}.db"
        store = Store(db)
        store.add_project(PROJ)
        ids = [store.create_task(project_id="proj", agent_id="security",
                                 title=f"tarefa {i}", kind="diagnose")
               for i in range(tasks)]
        store.close()
        return db, ids

    @staticmethod
    def raw(db, sql, params=()):
        conn = sqlite3.connect(db, timeout=5)
        try:
            rows = conn.execute(sql, params).fetchall()
            conn.commit()
            return rows
        finally:
            conn.close()

    def rebuild_tasks(self, db, gen_def, gen_expr="claim_generation",
                      idem_unique=True):
        conn = sqlite3.connect(db)
        conn.execute("PRAGMA foreign_keys=OFF")
        conn.execute("PRAGMA legacy_alter_table=ON")
        conn.execute("BEGIN")
        conn.execute("ALTER TABLE tasks RENAME TO tasks_old")
        conn.execute(f"""CREATE TABLE tasks (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          project_id TEXT NOT NULL REFERENCES projects(id),
          agent_id TEXT NOT NULL REFERENCES agents(id),
          title TEXT NOT NULL, kind TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'pending',
          attempts INTEGER NOT NULL DEFAULT 0,
          max_attempts INTEGER NOT NULL DEFAULT 3,
          payload TEXT NOT NULL DEFAULT '{{}}',
          result TEXT NOT NULL DEFAULT '{{}}',
          error TEXT NOT NULL DEFAULT '',
          idempotency_key TEXT {'UNIQUE' if idem_unique else ''},
          created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
          started_at TEXT, next_attempt_at TEXT,
          claim_generation {gen_def})""")
        if gen_expr is None:
            conn.execute(f"INSERT INTO tasks ({TASK_COLS}) "
                         f"SELECT {TASK_COLS} FROM tasks_old")
        else:
            conn.execute(
                f"INSERT INTO tasks ({TASK_COLS},claim_generation) "
                f"SELECT {TASK_COLS},{gen_expr} FROM tasks_old")
        conn.execute("DROP TABLE tasks_old")
        conn.execute("COMMIT")
        conn.close()

    def assert_refused(self, db):
        with self.assertRaises(sqlite3.DatabaseError) as ctx:
            Store(db)
        self.assertIs(type(ctx.exception), sqlite3.DatabaseError)

    def test_legado_preserva_estados_e_nao_reusa_token(self):
        db, ids = self.fresh(tasks=3)
        store = Store(db)
        claimed = store.claim_next_task()
        store.complete_task(claimed.id, {"ok": 1},
                            expected_attempts=claimed.attempts,
                            expected_generation=claimed.claim_generation)
        store.close()
        before = self.raw(db, f"SELECT {TASK_COLS} FROM tasks ORDER BY id")
        self.raw(db, "ALTER TABLE tasks DROP COLUMN claim_generation")
        self.raw(db, "ALTER TABLE tasks DROP COLUMN next_attempt_at")
        self.raw(db, "PRAGMA user_version=0")
        self.raw(db, "PRAGMA application_id=0")
        store = Store(db)
        self.assertEqual(
            self.raw(db, f"SELECT {TASK_COLS} FROM tasks ORDER BY id"),
            before)
        self.assertEqual([r[0] for r in self.raw(
            db, "SELECT claim_generation FROM tasks ORDER BY id")],
            [0, 0, 0])
        first = store.claim_next_task()
        self.assertEqual((first.attempts, first.claim_generation), (1, 1))
        store.release_claim(first.id, "transitorio",
                            expected_attempts=first.attempts,
                            delay_seconds=0,
                            expected_generation=first.claim_generation)
        second = store.claim_next_task()
        self.assertEqual((second.attempts, second.claim_generation),
                         (1, 2))
        with self.assertRaises(ValueError):
            store.complete_task(first.id, {"velho": 1},
                                expected_attempts=first.attempts,
                                expected_generation=first.claim_generation)
        store.close()

    def test_parcial_valido_preserva_geracao(self):
        db, _ids = self.fresh()
        self.raw(db, "UPDATE tasks SET claim_generation=5")
        self.raw(db, "PRAGMA user_version=0")
        self.raw(db, "PRAGMA application_id=0")
        store = Store(db)
        self.assertEqual(store.claim_next_task().claim_generation, 6)
        store.close()

    def test_valores_invalidos_pulam_sem_bloquear(self):
        for value in (-3, "lixo", 1.5, b"\x31", MAXI):
            db, ids = self.fresh(tasks=2)
            self.raw(db, "UPDATE tasks SET claim_generation=? WHERE id=?",
                     (value, ids[0]))
            store = Store(db)
            claimed = store.claim_next_task()
            self.assertEqual(claimed.id, ids[1], repr(value))
            store.close()

    def test_geracao_duplicada_entre_tarefas_nao_colide(self):
        db, ids = self.fresh(tasks=2)
        self.raw(db, "UPDATE tasks SET claim_generation=7")
        store = Store(db)
        for expected_id in ids:
            task = store.claim_next_task()
            self.assertEqual((task.id, task.claim_generation),
                             (expected_id, 8))
            store.complete_task(task.id, {"ok": 1},
                                expected_attempts=task.attempts,
                                expected_generation=task.claim_generation)
        store.close()

    def test_definicao_adulterada_recusada_na_abertura(self):
        variants = (
            ("INTEGER", "0"),
            ("INTEGER NOT NULL DEFAULT -5", "0"),
            ("INTEGER NOT NULL DEFAULT 'x'", "0"),
            (f"INTEGER NOT NULL DEFAULT {MAXI}", "0"),
            ("TEXT NOT NULL DEFAULT '0'", "'0'"),
            ("INTEGER NOT NULL DEFAULT 0 UNIQUE", "id"),
            ("INTEGER NOT NULL DEFAULT 0 CHECK(claim_generation<1)",
             "0"),
            ("INTEGER GENERATED ALWAYS AS (attempts) STORED", None),
        )
        for gen_def, gen_expr in variants:
            db, _ids = self.fresh(tasks=2)
            self.raw(db, "UPDATE tasks SET status='done'")
            self.rebuild_tasks(db, gen_def, gen_expr=gen_expr)
            with self.subTest(gen_def=gen_def):
                self.assert_refused(db)

    def test_trigger_e_indices_estranhos_recusados(self):
        db, _ = self.fresh()
        self.raw(db, "CREATE TRIGGER trg AFTER UPDATE OF "
                     "claim_generation ON tasks BEGIN "
                     "UPDATE tasks SET result='{\"f\":1}' "
                     "WHERE id=NEW.id; END")
        self.assert_refused(db)

        db, _ = self.fresh()
        self.raw(db, "CREATE INDEX idx_gen ON tasks(claim_generation)")
        self.assert_refused(db)

        # Nome permitido, coluna errada, sem unico real: nao abre.
        db, _ = self.fresh()
        self.rebuild_tasks(db, "INTEGER NOT NULL DEFAULT 0",
                           idem_unique=False)
        self.raw(db, "CREATE INDEX fabrica_tasks_idempotency_key "
                     "ON tasks(claim_generation)")
        self.assert_refused(db)

        db, _ = self.fresh(tasks=2)
        self.raw(db, "UPDATE tasks SET claim_generation=id")
        self.raw(db, "CREATE UNIQUE INDEX fabrica_tasks_idempotency_key "
                     "ON tasks(claim_generation)")
        self.assert_refused(db)

    def test_falha_na_migracao_rollback_integral(self):
        db, _ids = self.fresh(tasks=2)
        self.raw(db, "ALTER TABLE tasks DROP COLUMN claim_generation")
        self.raw(db, "ALTER TABLE tasks DROP COLUMN next_attempt_at")
        self.raw(db, "PRAGMA user_version=0")
        self.raw(db, "PRAGMA application_id=0")
        self.raw(db, "INSERT INTO approvals(task_id,action,created_at) "
                     "VALUES (999999,'push',"
                     "'2026-01-01T00:00:00+00:00')")
        self.assert_refused(db)
        cols = [r[1] for r in self.raw(db, "PRAGMA table_info(tasks)")]
        self.assertNotIn("claim_generation", cols)
        self.assertNotIn("next_attempt_at", cols)
        self.assertEqual(self.raw(db, "PRAGMA user_version")[0][0], 0)
        self.raw(db, "DELETE FROM approvals WHERE task_id=999999")
        store = Store(db)
        self.assertEqual(store.claim_next_task().claim_generation, 1)
        store.close()

    def test_migracao_concorrente_oito_processos(self):
        db, _ids = self.fresh(tasks=3)
        self.raw(db, "ALTER TABLE tasks DROP COLUMN claim_generation")
        self.raw(db, "PRAGMA user_version=0")
        self.raw(db, "PRAGMA application_id=0")
        barrier = self.dir / "go"
        child = (
            "import json,sys,time\n"
            "from pathlib import Path\n"
            f"sys.path.insert(0, {str(ROOT / 'src')!r})\n"
            "deadline=time.monotonic()+10\n"
            f"while not Path({str(barrier)!r}).exists():\n"
            "    assert time.monotonic()<deadline\n"
            "    time.sleep(0.005)\n"
            "from lume_fabrica.store import Store\n"
            "try:\n"
            f"    s=Store({str(db)!r}, busy_timeout_ms=10000); s.close()\n"
            "    print(json.dumps({'ok': True}))\n"
            "except BaseException as exc:\n"
            "    print(json.dumps({'ok': False,"
            " 'error': type(exc).__name__}))\n")
        procs = [subprocess.Popen([sys.executable, "-c", child],
                                  stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True)
                 for _ in range(8)]
        barrier.write_text("go")
        outs = [json.loads(p.communicate(timeout=30)[0].strip()
                           .splitlines()[-1]) for p in procs]
        self.assertTrue(all(o["ok"] for o in outs), outs)
        cols = [r[1] for r in self.raw(db, "PRAGMA table_info(tasks)")]
        self.assertEqual(cols.count("claim_generation"), 1)
        self.assertEqual([r[0] for r in self.raw(
            db, "SELECT claim_generation FROM tasks ORDER BY id")],
            [0, 0, 0])
        self.assertEqual(
            self.raw(db, "PRAGMA integrity_check")[0][0], "ok")


if __name__ == "__main__":
    unittest.main()
