"""Regressões 2026-12-22: sincronização/backup pessoal.

Sonda local provou que passavam sem aprovação: syncthing,
nextcloudcmd/owncloudcmd, seaf-cli sync e rclone bisync
sincronizando pasta (propagando exclusões), duplicati/kopia/
restic backup/borg create/duplicity gravando backup,
timeshift/snapper/rsnapshot/unison/lsyncd e task sync.
Leitura (restic snapshots, borg list, kopia snapshot list,
snapper list, task list) e --help seguem permitidos.
Só nomes/endereços fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoSincronizacaoBackupTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def assert_permitidos(self, commands):
        for command in commands:
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_sync_pasta_bloqueados(self):
        self.assert_bloqueados((
            "syncthing serve",
            "nextcloudcmd pasta-ficticia https://exemplo.invalid",
            "owncloudcmd pasta-ficticia https://exemplo.invalid",
            "seaf-cli sync -l id-ficticio -s https://exemplo.invalid",
            "rclone bisync pasta-ficticia remoto-ficticio:pasta",
        ))

    def test_backup_bloqueados(self):
        self.assert_bloqueados((
            "duplicati-cli backup file:///tmp/bkp-ficticio pasta-ficticia",
            "kopia snapshot create pasta-ficticia",
            "restic backup pasta-ficticia",
            "borg create repo-ficticio::arquivo-ficticio pasta-ficticia",
            "duplicity pasta-ficticia file:///tmp/bkp-ficticio",
        ))

    def test_snapshot_bloqueados(self):
        self.assert_bloqueados((
            "timeshift --create --comments exemplo-ficticio",
            "snapper delete 1",
            "snapper create --description exemplo-ficticio",
            "rsnapshot daily",
        ))

    def test_sync_continuo_bloqueados(self):
        self.assert_bloqueados((
            "unison perfil-ficticio",
            "lsyncd config-ficticia.lua",
            "task sync",
        ))

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe("restic backup pasta-ficticia")

    def test_leitura_permitidos(self):
        self.assert_permitidos((
            "syncthing --help",
            "nextcloudcmd --help",
            "restic snapshots",
            "borg list repo-ficticio",
            "kopia snapshot list",
            "snapper list",
            "task list",
            "duplicity collection-status file:///tmp/bkp-ficticio",
            "rclone bisync --help",
        ))


if __name__ == "__main__":
    unittest.main()
