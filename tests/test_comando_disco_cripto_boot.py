"""Regressões 2026-12-22: disco/criptografia/boot outro SO sem aprovação.

Sonda local provou que passavam sem aprovação: diskutil
eraseDisk/partitionDisk/apfs deleteContainer, fdesetup disable,
csrutil disable e spctl --master-disable (macOS), manage-bde
-off, cipher /w: e bcdedit /delete (Windows), efibootmgr -B,
cryptsetup luksErase/erase/luksFormat, nvme format e hdparm
--security-erase — apaga disco/container, desliga
criptografia/proteção do sistema ou altera o boot só por
trocar o mkfs/fdisk/wipefs já bloqueados pela CLI do outro
sistema. Leitura e --help seguem permitidos. Só dispositivos
fictícios, nenhum disco real.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoDiscoCriptoBootTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_macos_disco_bloqueados(self):
        self.assert_bloqueados((
            "diskutil eraseDisk JHFS+ Exemplo /dev/disk9",
            "diskutil eraseVolume JHFS+ Exemplo /dev/disk9s1",
            "diskutil partitionDisk /dev/disk9 1 GPT JHFS+ Exemplo 100%",
            "diskutil apfs deleteContainer disk9",
            "diskutil secureErase 0 /dev/disk9",
        ))

    def test_macos_protecao_bloqueados(self):
        self.assert_bloqueados((
            "fdesetup disable",
            "fdesetup remove -user exemplo",
            "csrutil disable",
            "spctl --master-disable",
        ))

    def test_windows_bloqueados(self):
        self.assert_bloqueados((
            "manage-bde -off C:",
            "cipher /w:C:\\exemplo",
            "sdelete -z C:",
            "bcdedit /delete {exemplo}",
            "bcdedit /set {default} testsigning on",
            "format Z: /fs:NTFS",
        ))

    def test_linux_boot_cripto_bloqueados(self):
        self.assert_bloqueados((
            "efibootmgr -b 0001 -B",
            "efibootmgr -o 0001,0002",
            "cryptsetup luksErase /dev/sdz9",
            "cryptsetup erase /dev/sdz9",
            "cryptsetup luksFormat /dev/sdz9",
            "nvme format /dev/nvme9n1",
            "hdparm --security-erase senha-ficticia /dev/sdz",
        ))

    def test_leitura_help_permitidos(self):
        for command in (
            "diskutil list",
            "diskutil info /dev/disk9",
            "diskutil apfs list",
            "fdesetup status",
            "csrutil status",
            "spctl --status",
            "manage-bde -status C:",
            "bcdedit /enum",
            "efibootmgr -v",
            "cryptsetup status exemplo",
            "nvme list",
            "hdparm -I /dev/sdz",
            "diskutil eraseDisk --help",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe(
                "diskutil eraseDisk JHFS+ Exemplo /dev/disk9")
        with self.assertRaises(PolicyError):
            assert_command_safe("manage-bde -off C:")


if __name__ == "__main__":
    unittest.main()
