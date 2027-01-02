"""Backup/abertura x concorrencia (sonda 2026-12-31, so ficticio):
migracao sob trava com revalidacao e rollback na recusa, snapshot de
leitura p/ banco atual, backup via temporario+hardlink atomico e
contagens da CLI vindas do snapshot gravado."""
import hashlib, io, json, os, sqlite3, sys, tempfile, threading, time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from lume_fabrica import cli as cli_mod
from lume_fabrica.models import Project
from lume_fabrica.store import Store

# Fixture legada corrigida (sonda ddl-residual 2026-12-31): FK
# presente como no SCHEMA real; FK ausente e DDL divergente.
OLD_SCHEMA = """
CREATE TABLE projects(id TEXT PRIMARY KEY,name TEXT NOT NULL,
 repository TEXT NOT NULL,authorized_branch TEXT NOT NULL,
 local_path TEXT NOT NULL DEFAULT '',test_command TEXT NOT NULL DEFAULT '',
 build_command TEXT NOT NULL DEFAULT '');
CREATE TABLE agents(id TEXT PRIMARY KEY,name TEXT NOT NULL,
 responsibility TEXT NOT NULL,capabilities TEXT NOT NULL DEFAULT '[]');
CREATE TABLE tasks(id INTEGER PRIMARY KEY AUTOINCREMENT,
 project_id TEXT NOT NULL REFERENCES projects(id),agent_id TEXT NOT NULL REFERENCES agents(id),title TEXT NOT NULL,
 kind TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'pending',
 attempts INTEGER NOT NULL DEFAULT 0,max_attempts INTEGER NOT NULL DEFAULT 3,
 payload TEXT NOT NULL DEFAULT '{}',result TEXT NOT NULL DEFAULT '{}',
 error TEXT NOT NULL DEFAULT '',idempotency_key TEXT UNIQUE,
 created_at TEXT NOT NULL,updated_at TEXT NOT NULL,started_at TEXT);
CREATE TABLE task_dependencies(task_id INTEGER NOT NULL REFERENCES tasks(id),
 depends_on INTEGER NOT NULL REFERENCES tasks(id),PRIMARY KEY(task_id,depends_on));
CREATE TABLE events(id INTEGER PRIMARY KEY AUTOINCREMENT,task_id INTEGER,
 level TEXT NOT NULL,message TEXT NOT NULL,created_at TEXT NOT NULL);
CREATE TABLE approvals(id INTEGER PRIMARY KEY AUTOINCREMENT,
 task_id INTEGER NOT NULL,action TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'pending',created_at TEXT NOT NULL,
 decided_at TEXT);
CREATE TABLE reports(id INTEGER PRIMARY KEY AUTOINCREMENT,
 project_id TEXT NOT NULL,title TEXT NOT NULL,body TEXT NOT NULL,
 created_at TEXT NOT NULL);
INSERT INTO projects VALUES('proj','P','dono/repo','dev/x','','','');
INSERT INTO tasks(project_id,agent_id,title,kind,created_at,updated_at)
 VALUES('proj','security','antiga','diagnose',
 '2026-01-01T00:00:00+00:00','2026-01-01T00:00:00+00:00');
"""


class BackupConcorrenciaTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def make_old(self, name="old.db"):
        path = self.root / name
        conn = sqlite3.connect(path)
        conn.executescript(OLD_SCHEMA)
        conn.commit(); conn.close()
        return path

    def make_current(self, name="x.db"):
        store = Store(self.root / name)
        store.add_project(Project("proj", "P", "dono/repo", "dev/x"))
        return store

    def test_abertura_antigo_simultanea(self):
        path = self.make_old()
        orig = Store._validate_existing
        barrier = threading.Barrier(4)
        local = threading.local()

        def synced(self):
            result = orig(self)
            if not getattr(local, "seen", False):
                local.seen = True
                barrier.wait(timeout=15)
            return result

        Store._validate_existing = synced
        errors = []
        def worker():
            try:
                store = Store(path)
                store.close()
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)
        threads = [threading.Thread(target=worker) for _ in range(4)]
        try:
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=30)
        finally:
            Store._validate_existing = orig
        self.assertEqual(errors, [])
        store = Store(path)
        try:
            self.assertEqual(
                store.status()["tasks_by_status"], {"pending": 1})
        finally:
            store.close()

    def test_janela_validacao_migracao_sem_intruso(self):
        cases = (
            ("trigger", "_validate_existing",
             "CREATE TRIGGER forge AFTER UPDATE OF status ON tasks "
             "BEGIN SELECT 1; END",
             "SELECT COUNT(*) FROM sqlite_master WHERE type='trigger'"),
            ("orfao", "_validate_restored",
             "INSERT INTO approvals(task_id,action,status,payload_hash,"
             "created_at) VALUES(9999,'push','approved','" + "0" * 64
             + "','2026-01-01T00:00:00+00:00')",
             "SELECT COUNT(*) FROM approvals WHERE task_id=9999"))
        for label, hook_name, sql, check in cases:
            with self.subTest(label=label):
                path = self.make_old(f"{label}.db")
                orig = getattr(Store, hook_name)
                state = {"done": False}

                def hook(self, *args, _orig=orig, _sql=sql, _path=path,
                         _state=state, **kwargs):
                    result = _orig(self, *args, **kwargs)
                    if not _state["done"]:
                        _state["done"] = True
                        conn = sqlite3.connect(_path, timeout=0.3)
                        try:
                            conn.execute(_sql); conn.commit()
                        except sqlite3.Error:
                            pass  # trava barrou o intruso
                        finally:
                            conn.close()
                    return result

                setattr(Store, hook_name, hook)
                try:
                    try:
                        store = Store(path)
                        store.close()
                        opened = True
                    except sqlite3.DatabaseError:
                        opened = False
                finally:
                    setattr(Store, hook_name, orig)
                conn = sqlite3.connect(path)
                present = conn.execute(check).fetchone()[0]
                conn.close()
                # Nunca abre carimbado com o intruso dentro.
                self.assertFalse(opened and present)

    def test_recusa_na_migracao_reverte_tudo(self):
        path = self.make_old()
        conn = sqlite3.connect(path)
        conn.execute(
            "INSERT INTO approvals(task_id,action,status,created_at) "
            "VALUES(9999,'push','approved','2026-01-01T00:00:00+00:00')")
        conn.commit(); conn.close()
        before = hashlib.sha256(path.read_bytes()).hexdigest()
        with self.assertRaises(sqlite3.DatabaseError):
            Store(path)
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),
                         before)
        conn = sqlite3.connect(path)
        self.assertEqual(
            conn.execute("PRAGMA user_version").fetchone()[0], 0)
        columns = {r[1] for r in conn.execute("PRAGMA table_info(tasks)")}
        conn.close()
        self.assertNotIn("next_attempt_at", columns)

    def test_abertura_atual_sob_tx_longa(self):
        store = self.make_current()
        raw = sqlite3.connect(self.root / "x.db", timeout=10)
        raw.execute("BEGIN IMMEDIATE")
        raw.execute(
            "INSERT INTO tasks(project_id,agent_id,title,kind,created_at,"
            "updated_at) VALUES('proj','security','parcial','diagnose',"
            "datetime('now'),datetime('now'))")
        opened = {}
        def opener():
            try:
                other = Store(self.root / "x.db")
                opened["tasks"] = other.status()["tasks_by_status"]
                other.close()
            except BaseException as exc:  # noqa: BLE001
                opened["erro"] = exc
        thread = threading.Thread(target=opener)
        thread.start(); thread.join(timeout=5)
        try:
            self.assertFalse(thread.is_alive())
            self.assertEqual(opened.get("tasks"), {})
        finally:
            raw.execute("ROLLBACK"); raw.close()
            thread.join(timeout=15)
            store.close()

    def test_backup_mesmo_destino_um_vencedor(self):
        store = self.make_current(); store.close()
        dest = self.root / "mesmo.db"
        results, errors = [], []
        start = threading.Barrier(8)
        def worker():
            try:
                own = Store(self.root / "x.db")
                start.wait(timeout=15)
                own.backup_to(dest)
                results.append(1)
                own.close()
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)
        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        self.assertEqual(len(results), 1)
        self.assertTrue(all(isinstance(e, ValueError) for e in errors))
        restored = Store(dest); restored.close()
        leftovers = [p.name for p in self.root.iterdir()
                     if "fabrica-backup" in p.name]
        self.assertEqual(leftovers, [])

    def test_backup_destino_trocado_por_symlink(self):
        store = self.make_current()
        victim = self.root / "vitima.db"
        conn = sqlite3.connect(victim)
        conn.execute("CREATE TABLE marcador(x)")
        conn.execute("INSERT INTO marcador VALUES('vitima')")
        conn.commit(); conn.close()
        dest = self.root / "backup.db"
        orig_close = os.close
        state = {"done": False}
        def swapping_close(fd):
            orig_close(fd)
            if not state["done"]:
                state["done"] = True
                dest.unlink(missing_ok=True)
                dest.symlink_to(victim)
        os.close = swapping_close
        try:
            with self.assertRaises(ValueError):
                store.backup_to(dest)
        finally:
            os.close = orig_close
            store.close()
        conn = sqlite3.connect(victim)
        self.assertEqual(
            conn.execute("SELECT x FROM marcador").fetchone(), ("vitima",))
        conn.close()

    def test_backup_destino_so_aparece_completo(self):
        store = self.make_current()
        store.db.execute("BEGIN IMMEDIATE")
        store.db.executemany(
            "INSERT INTO tasks(project_id,agent_id,title,kind,payload,"
            "created_at,updated_at) VALUES('proj','security',?,'diagnose',"
            "?,datetime('now'),datetime('now'))",
            [(f"t{i}", "x" * 2000) for i in range(3000)])
        store.db.execute("COMMIT")
        store.close()
        dest = self.root / "grande.db"
        observed = []
        def run_backup():
            own = Store(self.root / "x.db")
            own.backup_to(dest)
            own.close()
        thread = threading.Thread(target=run_backup)
        thread.start()
        while thread.is_alive():
            if dest.exists():
                observed.append(dest.stat().st_size)
            time.sleep(0.0005)
        thread.join(timeout=30)
        final = dest.stat().st_size
        self.assertTrue(all(size == final for size in observed))

    def test_cli_backup_contagens_do_snapshot(self):
        store = self.make_current()
        store.create_task(project_id="proj", agent_id="security",
                          title="antes", kind="diagnose")
        store.close()
        orig = Store.backup_to
        def backup_then_write(self, destination):
            result = orig(self, destination)
            self.create_task(project_id="proj", agent_id="security",
                             title="depois", kind="diagnose")
            return result
        Store.backup_to = backup_then_write
        dest = self.root / "cli-backup.db"
        out = io.StringIO()
        try:
            with redirect_stdout(out):
                rc = cli_mod.main(
                    ["--db", str(self.root / "x.db"), "backup", str(dest)])
        finally:
            Store.backup_to = orig
        self.assertEqual(rc, 0)
        printed = json.loads(out.getvalue())
        self.assertEqual(printed["tasks_by_status"], {"pending": 1})
        self.assertEqual(
            printed["sha256"],
            hashlib.sha256(dest.read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
