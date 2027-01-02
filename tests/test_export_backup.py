"""Export/backup/restauracao x complete (sonda 2026-12-31, so ficticio):
backup consistente inclui WAL e preserva complete/motivos/invalidos;
restauracao parcial/estrangeira/corrompida/orfa falha fechada na
abertura; leitura CLI nao cria banco limpo de ausente/vazio."""
import hashlib, io, json, sqlite3, stat, sys, tempfile, unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from lume_fabrica.cli import main
from lume_fabrica.models import Project
from lume_fabrica.store import Store


def analysis(complete=True, reasons=()):
    return {"complete": complete, "incomplete_reasons": list(reasons),
            "root_symlink": False, "exists": True, "path": "p",
            "files": 1, "extensions": {}, "extensions_truncated": False,
            "extensions_total": 0, "android_markers": [],
            "android_markers_truncated": False, "is_android": False,
            "truncated": False, "symlinks_skipped": 0,
            "symlinks_skipped_outside": 0,
            "ignored_entries": 1 if "ignored-entries" in reasons else 0,
            "scan_errors": 0}


class ExportBackupTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = self.root / "x.db"
        self.store = Store(self.db)
        self.store.add_project(Project("proj", "P", "dono/repo", "dev/x"))

    def tearDown(self):
        self.store.close(); self.tmp.cleanup()

    def cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = main(["--db", str(self.db), *argv])
        return rc, out.getvalue(), err.getvalue()

    def insert_done(self, result):
        raw = result if isinstance(result, str) else json.dumps(result)
        self.store.db.execute(
            "INSERT INTO tasks(project_id,agent_id,title,kind,status,"
            "result,created_at,updated_at) VALUES('proj','security','t',"
            "'security-audit','done',?,datetime('now'),datetime('now'))",
            (raw,))
        self.store.db.commit()

    def test_backup_preserva_complete_motivos_invalidos_e_wal(self):
        self.store.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        self.insert_done({"scanned": True, "complete": True,
                          "incomplete_reasons": [], "analysis": analysis(),
                          "secret_findings": [], "finding_count": 0})
        self.insert_done({"scanned": True, "complete": False,
                          "incomplete_reasons": ["ignored-entries"],
                          "analysis": analysis(False, ["ignored-entries"]),
                          "secret_findings": [], "finding_count": 0})
        self.insert_done({"scanned": True, "secret_findings": [],
                          "finding_count": 0})  # antigo, sem complete
        self.insert_done({"scanned": True, "complete": True,
                          "incomplete_reasons": ["ignored-entries"],
                          "analysis": analysis(), "secret_findings": [],
                          "finding_count": 0})  # invalido divergente
        self.store.create_task(project_id="proj", agent_id="security",
                               title="so-no-wal", kind="diagnose")
        before = self.store.status()
        dest = self.store.backup_to(self.root / "backup.db")
        self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o600)
        restored = Store(dest)
        try:
            after = restored.status()
        finally:
            restored.close()
        self.assertEqual(after["task_completeness"],
                         before["task_completeness"])
        self.assertEqual(after["tasks_by_status"],
                         {"done": 4, "pending": 1})
        summary = after["task_completeness"]["security-audit"]
        self.assertEqual((summary["complete"], summary["incomplete"],
                          summary["invalid"]), (1, 2, 1))

    def test_backup_guardas_nao_sobrescreve(self):
        dest = self.store.backup_to(self.root / "b.db")
        before = dest.read_bytes()
        for target in (dest, self.db, self.root / "x.db-wal"):
            with self.assertRaises((ValueError, sqlite3.Error)):
                self.store.backup_to(target)
        self.assertEqual(dest.read_bytes(), before)
        link = self.root / "link.db"
        link.symlink_to(self.root / "alvo.db")
        with self.assertRaises(ValueError):
            self.store.backup_to(link)
        self.assertFalse((self.root / "alvo.db").exists())
        self.store.db.execute("BEGIN IMMEDIATE")
        try:
            with self.assertRaises(ValueError):
                self.store.backup_to(self.root / "c.db")
        finally:
            self.store.db.execute("ROLLBACK")
        self.assertFalse((self.root / "c.db").exists())

    def test_cli_backup_sha_e_completude(self):
        self.insert_done({"scanned": True, "secret_findings": [],
                          "finding_count": 0})
        dest = self.root / "cli.db"
        rc, out, err = self.cli("backup", str(dest))
        self.assertEqual(rc, 0, err)
        data = json.loads(out)
        self.assertEqual(data["sha256"],
                         hashlib.sha256(dest.read_bytes()).hexdigest())
        self.assertEqual(
            data["task_completeness"]["security-audit"]["incomplete"], 1)
        rc, _, _ = self.cli("backup", str(dest))  # existente: recusa
        self.assertEqual(rc, 2)

    def test_cli_leitura_nao_cria_banco_limpo(self):
        self.store.close()
        self.db.unlink()
        for tail in (["status"], ["run"], ["agents"], ["approvals"],
                     ["backup", str(self.root / "b.db")]):
            rc, _, err = self.cli(*tail)
            self.assertEqual(rc, 2, tail)
            self.assertIn("Banco inacessível", json.loads(err)["error"])
            self.assertFalse(self.db.exists(), tail)
        self.db.write_bytes(b"")  # truncado a zero idem
        rc, _, _ = self.cli("status")
        self.assertEqual(rc, 2)
        self.assertEqual(self.db.read_bytes(), b"")
        rc, _, _ = self.cli("init")  # criar segue explicito
        self.assertEqual(rc, 0)
        self.store = Store(self.db)  # p/ tearDown fechar algo valido

    def test_parcial_com_dados_recusado(self):
        for table in ("task_dependencies", "approvals", "reports",
                      "events", "tasks", "projects", "agents"):
            with self.subTest(table=table):
                path = self.root / f"parcial-{table}.db"
                store = Store(path)
                store.add_project(Project("proj", "P", "dono/repo",
                                          "dev/x"))
                a = store.create_task(project_id="proj",
                                      agent_id="security", title="a",
                                      kind="security-audit")
                store.create_task(project_id="proj", agent_id="security",
                                  title="b", kind="diagnose",
                                  depends_on=[a])
                store.db.execute("PRAGMA foreign_keys=OFF")
                store.db.execute(f"DROP TABLE {table}")
                store.db.commit(); store.close()
                with self.assertRaises(sqlite3.DatabaseError):
                    Store(path)

    def test_schema_desconhecido_e_estrangeiro_sem_mutar(self):
        for label, sql in (
                ("trigger", "CREATE TRIGGER forge AFTER UPDATE OF status "
                            "ON tasks BEGIN SELECT 1; END"),
                ("view", "CREATE VIEW v AS SELECT id FROM tasks"),
                ("extra", "CREATE TABLE extra(x)"),
                ("coluna", "ALTER TABLE tasks ADD COLUMN extra TEXT"),
                ("versao", "PRAGMA user_version=999"),
                ("app", "PRAGMA application_id=12345")):
            with self.subTest(label=label):
                path = self.root / f"{label}.db"
                store = Store(path)
                store.db.execute(sql); store.db.commit(); store.close()
                with self.assertRaises(sqlite3.DatabaseError):
                    Store(path)
        foreign = self.root / "outro.db"
        conn = sqlite3.connect(foreign)
        conn.execute("CREATE TABLE t(x)")
        conn.execute("INSERT INTO t VALUES(1)")
        conn.commit(); conn.close()
        before = hashlib.sha256(foreign.read_bytes()).hexdigest()
        with self.assertRaises(sqlite3.DatabaseError):
            Store(foreign)
        self.assertEqual(hashlib.sha256(foreign.read_bytes()).hexdigest(),
                         before)

    def test_orfaos_recusados_na_abertura(self):
        cases = [
            "INSERT INTO tasks(project_id,agent_id,title,kind,status,"
            "created_at,updated_at) VALUES('ghost','security','o',"
            "'diagnose','pending',datetime('now'),datetime('now'))",
            "INSERT INTO approvals(task_id,action,status,payload_hash,"
            "created_at) VALUES(9999,'push','approved','" + "0" * 64 +
            "',datetime('now'))",
            "INSERT INTO reports(project_id,title,body,created_at) "
            "VALUES('ghost','t','b',datetime('now'))",
            "INSERT INTO events(task_id,level,message,created_at) "
            "VALUES(9999,'info','m',datetime('now'))",
        ]
        for i, sql in enumerate(cases):
            with self.subTest(i=i):
                path = self.root / f"orfao-{i}.db"
                store = Store(path)
                store.add_project(Project("proj", "P", "dono/repo",
                                          "dev/x"))
                store.db.execute("PRAGMA foreign_keys=OFF")
                store.db.execute(sql); store.db.commit(); store.close()
                with self.assertRaises(sqlite3.DatabaseError):
                    Store(path)

    def test_duplicado_sem_indice_unico_recusado(self):
        db = self.root / "dup.db"
        conn = sqlite3.connect(db)
        conn.executescript(
            "CREATE TABLE reports(id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "project_id TEXT NOT NULL,title TEXT NOT NULL,"
            "body TEXT NOT NULL,created_at TEXT NOT NULL,"
            "idempotency_key TEXT);"
            "INSERT INTO reports(project_id,title,body,created_at,"
            "idempotency_key) VALUES('proj','a','b',"
            "'2026-01-01T00:00:00+00:00','k1'),('proj','a2','b',"
            "'2026-01-01T00:00:00+00:00','k1');")
        conn.commit(); conn.close()
        with self.assertRaises(sqlite3.DatabaseError):
            Store(db)

    # Fixture legada com FK presente (sonda ddl-residual 2026-12-31).
    def test_antigo_migra_preserva_e_carimba(self):
        db = self.root / "old.db"
        conn = sqlite3.connect(db)
        conn.executescript("""
        CREATE TABLE projects(id TEXT PRIMARY KEY,name TEXT NOT NULL,
          repository TEXT NOT NULL,authorized_branch TEXT NOT NULL,
          local_path TEXT NOT NULL DEFAULT '',
          test_command TEXT NOT NULL DEFAULT '',
          build_command TEXT NOT NULL DEFAULT '');
        CREATE TABLE agents(id TEXT PRIMARY KEY,name TEXT NOT NULL,
          responsibility TEXT NOT NULL,
          capabilities TEXT NOT NULL DEFAULT '[]');
        CREATE TABLE tasks(id INTEGER PRIMARY KEY AUTOINCREMENT,
          project_id TEXT NOT NULL REFERENCES projects(id),agent_id TEXT NOT NULL REFERENCES agents(id),
          title TEXT NOT NULL,kind TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'pending',
          attempts INTEGER NOT NULL DEFAULT 0,
          max_attempts INTEGER NOT NULL DEFAULT 3,
          payload TEXT NOT NULL DEFAULT '{}',
          result TEXT NOT NULL DEFAULT '{}',
          error TEXT NOT NULL DEFAULT '',idempotency_key TEXT UNIQUE,
          created_at TEXT NOT NULL,updated_at TEXT NOT NULL,
          started_at TEXT);
        CREATE TABLE task_dependencies(task_id INTEGER NOT NULL REFERENCES tasks(id),
          depends_on INTEGER NOT NULL REFERENCES tasks(id),PRIMARY KEY(task_id,depends_on));
        CREATE TABLE events(id INTEGER PRIMARY KEY AUTOINCREMENT,
          task_id INTEGER,level TEXT NOT NULL,message TEXT NOT NULL,
          created_at TEXT NOT NULL);
        CREATE TABLE approvals(id INTEGER PRIMARY KEY AUTOINCREMENT,
          task_id INTEGER NOT NULL,action TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'pending',
          created_at TEXT NOT NULL,decided_at TEXT);
        CREATE TABLE reports(id INTEGER PRIMARY KEY AUTOINCREMENT,
          project_id TEXT NOT NULL,title TEXT NOT NULL,body TEXT NOT NULL,
          created_at TEXT NOT NULL);
        INSERT INTO projects VALUES('proj','P','dono/repo','dev/x','','','');
        INSERT INTO tasks(project_id,agent_id,title,kind,status,result,
          created_at,updated_at) VALUES('proj','security','t',
          'security-audit','done',
          '{"scanned":true,"secret_findings":[],"finding_count":0}',
          '2026-01-01T00:00:00+00:00','2026-01-01T00:00:00+00:00');
        """)
        conn.commit(); conn.close()
        store = Store(db)
        try:
            summary = store.status()["task_completeness"]["security-audit"]
            self.assertEqual(summary["incomplete_reasons"],
                             {"complete-missing": 1})
            self.assertEqual(
                store.db.execute("PRAGMA user_version").fetchone()[0], 1)
        finally:
            store.close()

    def test_corrupcao_integridade_recusada_e_symlink(self):
        for i in range(200):
            self.store.create_task(project_id="proj", agent_id="security",
                                   title=f"t{i}", kind="security-audit",
                                   payload={"x": "y" * 200},
                                   idempotency_key=f"k{i}")
        self.store.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        self.store.close()
        original = self.db.read_bytes()
        reproved = 0
        for offset in range(4096, len(original), 1024):
            blob = bytearray(original)
            blob[offset] ^= 0xFF
            candidate = self.root / "c.db"
            candidate.write_bytes(blob)
            conn = sqlite3.connect(f"file:{candidate}?mode=ro", uri=True)
            try:
                verdict = conn.execute(
                    "PRAGMA integrity_check(5)").fetchall()
            except sqlite3.Error:
                verdict = [("erro",)]
            conn.close()
            if verdict == [("ok",)]:
                continue
            reproved += 1
            with self.assertRaises(sqlite3.Error):
                Store(candidate)
        self.assertGreater(reproved, 0)
        link = self.root / "link.db"
        link.symlink_to(self.db)
        with self.assertRaises(ValueError):
            Store(link)
        self.store = Store(self.db)


if __name__ == "__main__":
    unittest.main()
