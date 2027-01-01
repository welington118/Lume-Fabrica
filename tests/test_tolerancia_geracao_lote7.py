"""Tolerancia de rollback do lote 7 a tasks.claim_generation (lote 8).

Banco ja migrado pelo lote 8 (coluna INTEGER NOT NULL DEFAULT 0, ultima
de tasks) abre no codigo do lote 7, que nunca le/escreve a coluna:
valores preservados, tarefa nova nasce com DEFAULT 0 e o claim antigo
nao incrementa a geracao. Qualquer divergencia de definicao recusa
fail-closed sem mutar. Fixture: banco do lote 7 + ALTER TABLE igual ao
da migracao do lote 8, com geracoes 1 e 7 gravadas.
"""
import hashlib
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from lume_fabrica.models import Project
from lume_fabrica.store import Store

CLAUSULA = "claim_generation INTEGER NOT NULL DEFAULT 0"


class ToleranciaGeracaoLote7Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def banco_lote8(self, nome="x.db"):
        """t1 running geracao 1, t2 pending geracao 7 (forma do lote 8)."""
        db = self.root / nome
        store = Store(db)
        store.add_project(Project("proj", "P", "dono/repo", "dev/x"))
        store.create_task(project_id="proj", agent_id="security",
                          title="t1", kind="security-audit",
                          idempotency_key="k1")
        store.create_task(project_id="proj", agent_id="security",
                          title="t2", kind="security-audit",
                          idempotency_key="k2")
        store.claim_next_task()
        store.close()
        raw = sqlite3.connect(db)
        raw.execute("ALTER TABLE tasks DROP COLUMN claim_generation")
        raw.execute(f"ALTER TABLE tasks ADD COLUMN {CLAUSULA}")
        raw.execute("UPDATE tasks SET claim_generation=1 WHERE id=1")
        raw.execute("UPDATE tasks SET claim_generation=7 WHERE id=2")
        raw.commit()
        raw.close()
        self._checkpoint(db)
        return db

    def _checkpoint(self, db):
        raw = sqlite3.connect(db)
        raw.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        raw.close()

    def _geracoes(self, db):
        raw = sqlite3.connect(db)
        try:
            return {r[0]: r[1] for r in raw.execute(
                "SELECT id, claim_generation FROM tasks ORDER BY id")}
        finally:
            raw.close()

    def _rebuild_tasks(self, db, transformar, copiar_sem=(), extra=()):
        raw = sqlite3.connect(db)
        raw.execute("PRAGMA foreign_keys=OFF")
        raw.execute("PRAGMA legacy_alter_table=ON")
        ddl = raw.execute(
            "SELECT sql FROM sqlite_master "
            "WHERE type='table' AND name='tasks'").fetchone()[0]
        cols = [r[1] for r in raw.execute("PRAGMA table_info(tasks)")
                if r[1] not in copiar_sem]
        raw.execute("ALTER TABLE tasks RENAME TO tasks_old")
        raw.execute(transformar(ddl))
        lista = ",".join(cols)
        raw.execute(
            f"INSERT INTO tasks({lista}) SELECT {lista} FROM tasks_old")
        raw.execute("DROP TABLE tasks_old")
        for sql in extra:
            raw.execute(sql)
        raw.commit()
        raw.close()
        self._checkpoint(db)

    def test_banco_lote8_abre_escreve_claim_preserva_geracoes(self):
        db = self.banco_lote8()
        store = Store(db)
        t3 = store.create_task(project_id="proj", agent_id="security",
                               title="t3", kind="security-audit",
                               idempotency_key="k3")
        claimed = store.claim_next_task()
        store.close()
        self.assertEqual(claimed.id, 2)
        # Lote 8: claim incrementa a geracao (7 -> 8); tarefa nova
        # nasce com o DEFAULT 0 da coluna.
        self.assertEqual(self._geracoes(db), {1: 1, 2: 8, t3: 0})
        # Segunda abertura nao bricka o banco.
        Store(db).close()
        self.assertEqual(self._geracoes(db), {1: 1, 2: 8, t3: 0})

    def test_legado_sem_coluna_abre_igual(self):
        db = self.root / "legado.db"
        store = Store(db)
        store.add_project(Project("proj", "P", "dono/repo", "dev/x"))
        store.create_task(project_id="proj", agent_id="security",
                          title="t1", kind="security-audit",
                          idempotency_key="k1")
        store.close()
        store = Store(db)
        self.assertEqual(store.claim_next_task().id, 1)
        cols = [r[1] for r in store.db.execute("PRAGMA table_info(tasks)")]
        store.close()
        self.assertIn("claim_generation", cols)  # lote 8 migra

    def test_definicao_minuscula_e_parenteses_abrem(self):
        # Caixa do tipo nao muda a definicao; DEFAULT (0) e normalizado
        # pelo SQLite para "0", indistinguivel do legitimo.
        for nome, clausula in (
                ("minusculo", "claim_generation integer not null default 0"),
                ("parenteses",
                 "claim_generation INTEGER NOT NULL DEFAULT (0)")):
            with self.subTest(nome=nome):
                db = self.banco_lote8(f"{nome}.db")
                self._rebuild_tasks(
                    db, lambda ddl, c=clausula: ddl.replace(CLAUSULA, c))
                Store(db).close()
                self.assertEqual(self._geracoes(db), {1: 1, 2: 7})

    def test_variantes_divergentes_recusadas_sem_mutar(self):
        variantes = [
            ("tipo-text", "claim_generation TEXT NOT NULL DEFAULT 0"),
            ("tipo-int", "claim_generation INT NOT NULL DEFAULT 0"),
            ("nullable", "claim_generation INTEGER DEFAULT 0"),
            ("default-menos5",
             "claim_generation INTEGER NOT NULL DEFAULT -5"),
            ("default-texto",
             "claim_generation INTEGER NOT NULL DEFAULT 'x'"),
            ("default-teto", "claim_generation INTEGER NOT NULL "
             "DEFAULT 9223372036854775807"),
            ("default-ausente", "claim_generation INTEGER NOT NULL"),
            ("default-00", "claim_generation INTEGER NOT NULL DEFAULT 00"),
            ("default-mais0",
             "claim_generation INTEGER NOT NULL DEFAULT +0"),
            ("default-0ponto0",
             "claim_generation INTEGER NOT NULL DEFAULT 0.0"),
            ("unique-inline", CLAUSULA + " UNIQUE"),
            ("fk", CLAUSULA + " REFERENCES tasks(id)"),
        ]
        for nome, clausula in variantes:
            with self.subTest(nome=nome):
                db = self.banco_lote8(f"{nome}.db")
                if nome == "fk":
                    raw = sqlite3.connect(db)
                    raw.execute(
                        "UPDATE tasks SET claim_generation=2 WHERE id=2")
                    raw.commit(); raw.close(); self._checkpoint(db)
                self._rebuild_tasks(
                    db, lambda ddl, c=clausula: ddl.replace(CLAUSULA, c))
                self._assert_recusado_sem_mutar(db)

    def test_gerada_check_indice_posicao_e_outros_recusados(self):
        casos = [
            ("gerada-stored",
             lambda ddl: ddl.replace(
                 CLAUSULA, "claim_generation INTEGER GENERATED ALWAYS "
                 "AS (attempts) STORED"),
             ("claim_generation",), ()),
            ("gerada-virtual",
             lambda ddl: ddl.replace(
                 CLAUSULA, "claim_generation INTEGER GENERATED ALWAYS "
                 "AS (attempts) VIRTUAL"),
             ("claim_generation",), ()),
            ("check",
             lambda ddl: ddl[:-1] + ", CHECK (claim_generation >= 0))",
             (), ()),
            ("indice-nome-permitido", lambda ddl: ddl, (),
             ("CREATE UNIQUE INDEX fabrica_tasks_idempotency_key "
              "ON tasks(claim_generation)",)),
            ("posicao-trocada",
             lambda ddl: ddl.replace(
                 "next_attempt_at TEXT, " + CLAUSULA,
                 CLAUSULA + ", next_attempt_at TEXT"),
             (), ()),
            ("sem-next-attempt",
             lambda ddl: ddl.replace("next_attempt_at TEXT, ", ""),
             ("next_attempt_at",), ()),
            ("outra-coluna-desconhecida",
             lambda ddl: ddl[:-1] + ", extra_col TEXT)", (), ()),
            ("claim-em-reports", lambda ddl: ddl, (),
             (f"ALTER TABLE reports ADD COLUMN {CLAUSULA}",)),
            ("trigger-em-tasks", lambda ddl: ddl, (),
             ("CREATE TRIGGER trg_gen AFTER UPDATE ON tasks "
              "BEGIN SELECT 1; END",)),
        ]
        for nome, transformar, copiar_sem, extra in casos:
            with self.subTest(nome=nome):
                db = self.banco_lote8(f"{nome}.db")
                self._rebuild_tasks(db, transformar, copiar_sem, extra)
                self._assert_recusado_sem_mutar(db)

    def _assert_recusado_sem_mutar(self, db):
        antes = hashlib.sha256(db.read_bytes()).hexdigest()
        with self.assertRaises(sqlite3.DatabaseError) as ctx:
            Store(db)
        self.assertIn("recusad", str(ctx.exception))
        self._checkpoint(db)
        self.assertEqual(hashlib.sha256(db.read_bytes()).hexdigest(),
                         antes)


if __name__ == "__main__":
    unittest.main()
