"""Restore seguro (sonda restauracao-interrupcao 2026-12-31, so
ficticio): copiar backup por cima de .db com -wal velho ressuscitava
dados pos-backup em silencio e nao havia funcao/comando restore.
restore_backup so aceita caminho novo limpo, valida sha256/
integridade/conteudo no temporario marcado antes do nome final
existir, e nunca toca o backup de origem."""
import hashlib, os, sqlite3, subprocess, sys, tempfile, time, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from lume_fabrica.cli import main as cli_main
from lume_fabrica.models import Project
from lume_fabrica.store import Store, _cleanup_orphan_backup_tmps

PROJ = Project("proj", "P", "dono/repo", "dev/x", "", "", "")


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class RestoreSeguroTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        store = Store(self.root / "fabrica.db")
        store.add_project(PROJ)
        self.backup = store.backup_to(self.root / "backup.db")
        store.close()
        self.backup_sha = sha(self.backup)

    def tearDown(self):
        self.tmp.cleanup()

    def test_restore_caminho_novo_abre_e_preserva_origem(self):
        dest = self.root / "restaurado.db"
        result = Store.restore_backup(
            self.backup, dest, expected_sha256=self.backup_sha)
        self.assertEqual(result["path"], dest)
        self.assertEqual(result["sha256"], self.backup_sha)
        self.assertEqual(sha(self.backup), self.backup_sha)
        restored = Store(dest)
        try:
            self.assertEqual(restored.get_project("proj").id, "proj")
        finally:
            restored.close()
        leftovers = [p.name for p in self.root.iterdir()
                     if "fabrica-restore" in p.name]
        self.assertEqual(leftovers, [])

    def test_destino_existente_recusado_sem_tocar(self):
        dest = self.root / "fabrica.db"
        before = sha(dest)
        with self.assertRaises(ValueError):
            Store.restore_backup(self.backup, dest)
        self.assertEqual(sha(dest), before)

    def test_wal_velho_ao_lado_do_destino_recusado(self):
        dest = self.root / "novo.db"
        Path(str(dest) + "-wal").write_bytes(b"wal-velho")
        with self.assertRaises(ValueError):
            Store.restore_backup(self.backup, dest)
        self.assertFalse(dest.exists())

    def test_backup_com_sidecar_recusado(self):
        Path(str(self.backup) + "-wal").write_bytes(b"x")
        with self.assertRaises(ValueError):
            Store.restore_backup(self.backup, self.root / "novo.db")
        self.assertFalse((self.root / "novo.db").exists())

    def test_sha_divergente_recusa_sem_destino(self):
        dest = self.root / "novo.db"
        with self.assertRaises(ValueError):
            Store.restore_backup(
                self.backup, dest, expected_sha256="0" * 64)
        self.assertFalse(dest.exists())
        self.assertEqual(sha(self.backup), self.backup_sha)

    def test_backup_corrompido_recusado_sem_destino(self):
        bad = self.root / "corrompido.db"
        data = bytearray(self.backup.read_bytes())
        data[100:200] = b"\xff" * 100
        bad.write_bytes(bytes(data))
        dest = self.root / "novo.db"
        with self.assertRaises((ValueError, sqlite3.Error)):
            Store.restore_backup(bad, dest)
        self.assertFalse(dest.exists())

    def test_backup_ausente_vazio_symlink_recusados(self):
        empty = self.root / "vazio.db"
        empty.write_bytes(b"")
        link = self.root / "link.db"
        link.symlink_to(self.backup)
        for source in (self.root / "ausente.db", empty, link):
            with self.assertRaises(ValueError):
                Store.restore_backup(source, self.root / "novo.db")
        self.assertFalse((self.root / "novo.db").exists())

    def test_destino_e_o_proprio_backup_recusado(self):
        with self.assertRaises(ValueError):
            Store.restore_backup(self.backup, self.backup)
        self.assertEqual(sha(self.backup), self.backup_sha)

    def test_orfao_restore_recolhido_como_backup(self):
        proc = subprocess.Popen([sys.executable, "-c", "pass"])
        proc.wait(timeout=30)
        orphan = self.root / f".fabrica-restore-{proc.pid}-0123456789abcdef.tmp"
        orphan.write_bytes(b"parcial")
        old = time.time() - 2 * 3600
        os.utime(orphan, (old, old))
        removed = _cleanup_orphan_backup_tmps(self.root)
        self.assertGreaterEqual(removed, 1)
        self.assertFalse(orphan.exists())

    def test_cli_restore_nao_cria_db_padrao(self):
        dest = self.root / "via-cli.db"
        db_padrao = self.root / "padrao.db"
        rc = cli_main(["--db", str(db_padrao), "restore",
                       str(self.backup), str(dest),
                       "--sha256", self.backup_sha])
        self.assertEqual(rc, 0)
        self.assertTrue(dest.is_file())
        self.assertFalse(db_padrao.exists())

    def test_cli_restore_sha_errado_rc2_sem_destino(self):
        dest = self.root / "via-cli.db"
        rc = cli_main(["restore", str(self.backup), str(dest),
                       "--sha256", "0" * 64])
        self.assertEqual(rc, 2)
        self.assertFalse(dest.exists())


if __name__ == "__main__":
    unittest.main()
