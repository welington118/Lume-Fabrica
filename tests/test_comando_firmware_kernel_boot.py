"""Regressões 2026-12-22: firmware/kernel/bootloader sem aprovação.

Sonda local provou que passavam sem aprovação: fwupdmgr
update/install, flashrom -w, esptool write_flash/erase_flash,
dfu-util -D, avrdude -U flash:w:, stm32flash -w, heimdall
flash, kextload/kmutil load, mokutil --import/
--disable-validation, sbctl enroll-keys e
grub-install/bootctl install/update-grub — grava
firmware/boot ou carrega código no kernel (brick/persistência)
só por trocar o mkfs/insmod já bloqueados pela CLI de
gravação. Leitura e --help seguem permitidos. Só nomes
fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoFirmwareKernelBootTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_firmware_bloqueados(self):
        self.assert_bloqueados((
            "fwupdmgr update",
            "fwupdmgr install exemplo.cab",
            "fwupdmgr downgrade",
            "flashrom -w bios-exemplo.bin",
            "flashrom --write bios-exemplo.bin",
            "flashrom -E",
        ))

    def test_flash_dispositivo_bloqueados(self):
        self.assert_bloqueados((
            "esptool.py write_flash 0x0 exemplo.bin",
            "esptool erase_flash",
            "dfu-util -D exemplo.bin",
            "dfu-util --download exemplo.bin",
            "avrdude -U flash:w:exemplo.hex",
            "stm32flash -w exemplo.bin /dev/ttyExemplo",
            "heimdall flash --RECOVERY exemplo.img",
            "rkdeveloptool wl 0 exemplo.img",
        ))

    def test_kernel_bloqueados(self):
        self.assert_bloqueados((
            "kextload /tmp/exemplo.kext",
            "kextunload /tmp/exemplo.kext",
            "kmutil load -p /tmp/exemplo.kext",
            "kmutil unload -b com.exemplo.kext",
        ))

    def test_boot_secureboot_bloqueados(self):
        self.assert_bloqueados((
            "mokutil --import chave-exemplo.der",
            "mokutil --disable-validation",
            "sbctl enroll-keys",
            "grub-install /dev/exemplo",
            "update-grub",
            "bootctl install",
            "bootctl remove",
        ))

    def test_leitura_help_permitidos(self):
        for command in (
            "fwupdmgr get-devices",
            "fwupdmgr get-updates",
            "flashrom -r copia-exemplo.bin",
            "esptool.py chip_id",
            "esptool read_flash 0 4096 copia.bin",
            "dfu-util -l",
            "mokutil --list-enrolled",
            "mokutil --sb-state",
            "sbctl status",
            "bootctl status",
            "fwupdmgr update --help",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe("fwupdmgr update")
        with self.assertRaises(PolicyError):
            assert_command_safe("flashrom -w bios-exemplo.bin")


if __name__ == "__main__":
    unittest.main()
