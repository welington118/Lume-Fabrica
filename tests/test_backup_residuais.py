"""Residuais do backup/Store (sonda backup-residuais 2026-12-31,
so ficticio): contencao alem do busy_timeout vira StoreBusyError
tipado (padrao 10 s documentado, injetavel p/ teste nao esperar),
temporario orfao de crash e recolhido com marca de pid+idade sem
apagar temporario de execucao viva, e Store de outra thread falha
claro (StoreThreadError) antes de gravar - um Store por
thread/processo. Snapshot consistente != autenticidade."""
import os, sqlite3, subprocess, sys, tempfile, threading, time, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from lume_fabrica.models import Project
from lume_fabrica.store import (
    BUSY_TIMEOUT_MS, Store, StoreBusyError, StoreThreadError,
    _cleanup_orphan_backup_tmps)

PROJ = Project("proj", "P", "dono/repo", "dev/x", "", "", "")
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
"""


def dead_pid():
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    proc.wait(timeout=30)
    return proc.pid


class BackupResiduaisTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def make_db(self, name="fabrica.db"):
        path = self.root / name
        Store(path).close()
        return path

    def hold_write_lock(self, path):
        holder = sqlite3.connect(path, timeout=5)
        holder.execute("BEGIN IMMEDIATE")
        holder.execute("UPDATE agents SET name=name WHERE id='security'")
        return holder

    # -- (1) contencao alem do busy_timeout --------------------------
    def test_busy_padrao_10s_e_parametro_validado(self):
        self.assertEqual(BUSY_TIMEOUT_MS, 10_000)
        store = Store(self.root / "f.db")
        self.assertEqual(
            store.db.execute("PRAGMA busy_timeout").fetchone()[0], 10_000)
        store.close()
        for bad in (-1, 600_001, True, "200", 1.5):
            with self.assertRaises(ValueError):
                Store(self.root / "f.db", busy_timeout_ms=bad)

    def test_contencao_escrita_erro_tipado_sem_vazar_caminho(self):
        db = self.make_db("SEGREDO-FICTICIO.db")
        holder = self.hold_write_lock(db)
        victim = Store(db, busy_timeout_ms=200)
        t0 = time.monotonic()
        with self.assertRaises(StoreBusyError) as ctx:
            victim.add_project(PROJ)
        self.assertLess(time.monotonic() - t0, 5)
        self.assertIsInstance(ctx.exception, sqlite3.OperationalError)
        self.assertIn("busy_timeout=200", str(ctx.exception))
        self.assertNotIn("SEGREDO-FICTICIO", str(ctx.exception))
        with self.assertRaises(KeyError):
            victim.get_project("proj")
        holder.execute("ROLLBACK"); holder.close()
        victim.add_project(PROJ)  # retry apos liberar funciona
        self.assertEqual(victim.get_project("proj").id, "proj")
        victim.close()

    def test_contencao_abertura_banco_antigo_tipado_e_intacto(self):
        old = self.root / "old.db"
        conn = sqlite3.connect(old); conn.executescript(OLD_SCHEMA)
        conn.commit(); conn.close()
        holder = sqlite3.connect(old, timeout=5)
        holder.execute("BEGIN IMMEDIATE")
        holder.execute("UPDATE projects SET name=name")
        with self.assertRaises(StoreBusyError):
            Store(old, busy_timeout_ms=200)
        holder.execute("ROLLBACK"); holder.close()
        check = sqlite3.connect(old)
        self.assertEqual(
            check.execute("PRAGMA user_version").fetchone()[0], 0)
        check.close()
        Store(old).close()  # migra apos liberar

    # -- (2) orfaos ---------------------------------------------------
    def plant(self, directory, name, age_seconds, content=b"x"):
        path = directory / name
        path.write_bytes(content)
        when = time.time() - age_seconds
        os.utime(path, (when, when))
        return path

    def test_limpeza_orfao_marcado_morto_e_velho_com_sidecars(self):
        pid = dead_pid()
        main = self.plant(self.root, f".fabrica-backup-{pid}-0123456789abcdef.tmp", 2 * 3600)
        wal = self.plant(self.root, main.name + "-wal", 2 * 3600)
        journal = self.plant(self.root, main.name + "-journal", 2 * 3600)
        self.assertEqual(_cleanup_orphan_backup_tmps(self.root), 3)
        self.assertFalse(main.exists() or wal.exists() or journal.exists())

    def test_limpeza_preserva_jovem_vivo_legado_jovem_e_estranhos(self):
        pid = dead_pid()
        keep = [
            # marcado, dono morto, mas jovem (<1 h)
            self.plant(self.root, f".fabrica-backup-{pid}-aaaaaaaaaaaaaaaa.tmp", 60),
            # marcado, dono vivo (este processo), mesmo velho
            self.plant(self.root, f".fabrica-backup-{os.getpid()}-bbbbbbbbbbbbbbbb.tmp", 5 * 3600),
            # legado sem pid com 2 h (<24 h)
            self.plant(self.root, ".fabrica-backup-cccccccccccccccc.tmp", 2 * 3600),
            # mtime no futuro
            self.plant(self.root, f".fabrica-backup-{pid}-dddddddddddddddd.tmp", -3600),
            # nome parecido mas nao e temporario nosso
            self.plant(self.root, ".fabrica-backup-xyz.tmp", 30 * 3600),
            self.plant(self.root, "backup-importante.db", 30 * 3600),
        ]
        self.assertEqual(_cleanup_orphan_backup_tmps(self.root), 0)
        for path in keep:
            self.assertTrue(path.exists(), path.name)

    def test_limpeza_legado_velho_e_sidecar_jovem_protege_grupo(self):
        legacy = self.plant(
            self.root, ".fabrica-backup-eeeeeeeeeeeeeeee.tmp", 25 * 3600)
        pid = dead_pid()
        main = self.plant(
            self.root, f".fabrica-backup-{pid}-ffffffffffffffff.tmp", 2 * 3600)
        sidecar = self.plant(self.root, main.name + "-wal", 10)
        self.assertEqual(_cleanup_orphan_backup_tmps(self.root), 1)
        self.assertFalse(legacy.exists())
        self.assertTrue(main.exists() and sidecar.exists())

    def test_limpeza_nao_toca_symlink_nem_diretorio(self):
        pid = dead_pid()
        target = self.plant(self.root, "vitima.txt", 0, b"intacta")
        link = self.root / f".fabrica-backup-{pid}-1111111111111111.tmp"
        link.symlink_to(target)
        folder = self.root / f".fabrica-backup-{pid}-2222222222222222.tmp"
        folder.mkdir()
        when = time.time() - 5 * 3600
        os.utime(link, (when, when), follow_symlinks=False)
        os.utime(folder, (when, when))
        self.assertEqual(_cleanup_orphan_backup_tmps(self.root), 0)
        self.assertTrue(link.is_symlink() and folder.is_dir())
        self.assertEqual(target.read_bytes(), b"intacta")

    def test_backup_recolhe_orfao_e_nao_deixa_residuo(self):
        db = self.make_db()
        dest_dir = self.root / "backups"; dest_dir.mkdir()
        orphan = self.plant(
            dest_dir, f".fabrica-backup-{dead_pid()}-3333333333333333.tmp",
            2 * 3600)
        store = Store(db)
        dest = store.backup_to(dest_dir / "b.db")
        store.close()
        self.assertFalse(orphan.exists())
        self.assertTrue(dest.exists())
        self.assertEqual(
            list(dest_dir.glob(".fabrica-backup-*.tmp")), [])
        restored = Store(dest); restored.close()

    def test_crash_no_backup_deixa_marcado_e_proximo_recolhe(self):
        db = self.make_db()
        dest_dir = self.root / "backups"; dest_dir.mkdir()
        child = self.root / "child.py"
        child.write_text(
            "import os, sys\n"
            "from pathlib import Path\n"
            f"sys.path.insert(0, {str(Path(__file__).resolve().parents[1] / 'src')!r})\n"
            "from lume_fabrica.store import Store\n"
            "Path.hardlink_to = lambda self, target: os._exit(9)\n"
            f"Store({str(db)!r}).backup_to({str(dest_dir / 'b1.db')!r})\n")
        proc = subprocess.Popen([sys.executable, str(child)],
                                stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True)
        proc.communicate(timeout=60)
        self.assertEqual(proc.returncode, 9)
        self.assertFalse((dest_dir / "b1.db").exists())
        orphans = list(dest_dir.glob(".fabrica-backup-*.tmp"))
        self.assertEqual(len(orphans), 1)
        self.assertIn(f"-{proc.pid}-", orphans[0].name)
        when = time.time() - 2 * 3600
        os.utime(orphans[0], (when, when))
        store = Store(db)
        store.backup_to(dest_dir / "b2.db")
        store.close()
        self.assertFalse(orphans[0].exists())

    def test_temporario_vivo_sobrevive_a_limpeza(self):
        db = self.make_db()
        dest_dir = self.root / "live"; dest_dir.mkdir()
        dest = dest_dir / "live.db"
        child = self.root / "slow.py"
        child.write_text(
            "import sys, time\n"
            "from pathlib import Path\n"
            f"sys.path.insert(0, {str(Path(__file__).resolve().parents[1] / 'src')!r})\n"
            "from lume_fabrica.store import Store\n"
            "real = Path.hardlink_to\n"
            "def slow(self, target):\n"
            f"    Path({str(dest) + '.ready'!r}).write_text('x')\n"
            "    time.sleep(3)\n"
            "    return real(self, target)\n"
            "Path.hardlink_to = slow\n"
            f"Store({str(db)!r}).backup_to({str(dest)!r})\n"
            "print('ok')\n")
        proc = subprocess.Popen([sys.executable, str(child)],
                                stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True)
        ready = Path(str(dest) + ".ready")
        for _ in range(200):
            if ready.exists() and list(dest_dir.glob(".fabrica-backup-*.tmp")):
                break
            time.sleep(0.05)
        live = list(dest_dir.glob(".fabrica-backup-*.tmp"))
        self.assertEqual(len(live), 1)
        when = time.time() - 5 * 3600  # idade nao autoriza apagar vivo
        os.utime(live[0], (when, when))
        store = Store(db)
        store.backup_to(dest_dir / "outro.db")
        store.close()
        self.assertTrue(live[0].exists())
        out, _ = proc.communicate(timeout=30)
        self.assertIn("ok", out)
        self.assertTrue(dest.exists())

    # -- (3) thread dona ----------------------------------------------
    def test_outra_thread_falha_clara_sem_gravar(self):
        db = self.make_db()
        store = Store(db)
        results = {}

        def misuse():
            for label, fn in (
                    ("status", lambda: store.status()),
                    ("execute", lambda: store.db.execute("SELECT 1")),
                    ("cursor", lambda: store.db.cursor()),
                    ("in_transaction", lambda: store.db.in_transaction),
                    ("add_project", lambda: store.add_project(PROJ)),
                    ("backup", lambda: store.backup_to(self.root / "x.db")),
                    ("close", lambda: store.close())):
                try:
                    fn()
                    results[label] = None
                except Exception as exc:  # noqa: BLE001
                    results[label] = exc

        thread = threading.Thread(target=misuse)
        thread.start(); thread.join(timeout=30)
        for label, exc in results.items():
            self.assertIsInstance(exc, StoreThreadError, label)
            self.assertIsInstance(exc, sqlite3.ProgrammingError, label)
        with self.assertRaises(KeyError):
            store.get_project("proj")
        self.assertFalse((self.root / "x.db").exists())
        store.add_project(PROJ)  # dona segue trabalhando
        store.close()

    def test_store_por_thread_funciona(self):
        db = self.make_db()
        errors = []

        def worker():
            try:
                store = Store(db)
                store.add_project(PROJ)
                store.status()
                store.close()
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        thread = threading.Thread(target=worker)
        thread.start(); thread.join(timeout=30)
        self.assertEqual(errors, [])

    @unittest.skipUnless(hasattr(os, "fork"), "sem fork")
    def test_store_nao_herdado_apos_fork(self):
        db = self.make_db()
        store = Store(db)
        read_fd, write_fd = os.pipe()
        pid = os.fork()
        if pid == 0:  # filho: nao usar o Store do pai
            os.close(read_fd)
            try:
                store.status()
                os.write(write_fd, b"sem-erro")
            except StoreThreadError:
                os.write(write_fd, b"StoreThreadError")
            except BaseException as exc:  # noqa: BLE001
                os.write(write_fd, type(exc).__name__.encode())
            os._exit(0)
        os.close(write_fd)
        result = os.read(read_fd, 100).decode()
        os.close(read_fd)
        os.waitpid(pid, 0)
        self.assertEqual(result, "StoreThreadError")
        store.close()


if __name__ == "__main__":
    unittest.main()
