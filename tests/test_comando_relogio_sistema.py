"""Regressões 2026-12-22: alteração de relógio sem aprovação.

Sonda local provou que passavam sem aprovação: date -s/--set e
operando BSD, timedatectl set-time/set-timezone/set-ntp, hwclock
--systohc/--set/-w, ntpdate <host>, sntp -sS <host>, chronyc
makestep/settime, w32tm /config, Set-Date/Set-TimeZone,
systemsetup -setdate/-setusingnetworktime, adjtimex --tick e
faketime/datefudge — muda ou finge a hora e compromete carimbo
de log/evidência. Leitura (date, date -d, timedatectl status,
hwclock --show, ntpdate -q, sntp sem -s, chronyc tracking,
w32tm /query, Get-Date, systemsetup -get*) e --help seguem
permitidos. Só nomes/endereços fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoRelogioSistemaTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def assert_permitidos(self, commands):
        for command in commands:
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_date_timedatectl_bloqueados(self):
        self.assert_bloqueados((
            "date -s '2026-01-01 00:00'",
            "date --set='2026-01-01 00:00'",
            "sudo date -s '2026-01-01'",
            "date 010100002026",
            "timedatectl set-time '2026-01-01 00:00:00'",
            "timedatectl set-timezone UTC",
            "timedatectl set-ntp false",
            "timedatectl set-local-rtc 1",
        ))

    def test_hwclock_ntp_bloqueados(self):
        self.assert_bloqueados((
            "hwclock --systohc",
            "hwclock --hctosys",
            "hwclock --set --date='2026-01-01'",
            "hwclock -w",
            "ntpdate pool.exemplo.invalid",
            "ntpdate -b pool.exemplo.invalid",
            "sntp -sS exemplo.invalid",
            "chronyc makestep",
            "chronyc settime 0",
        ))

    def test_outro_so_e_falsificacao_bloqueados(self):
        self.assert_bloqueados((
            "w32tm /config /manualpeerlist:exemplo.invalid",
            "w32tm /resync",
            "Set-Date -Date '2026-01-01'",
            "Set-TimeZone -Id UTC",
            "systemsetup -setdate 01:01:2026",
            "systemsetup -setusingnetworktime off",
            "adjtimex --tick 10000",
            "faketime '2026-01-01' make test",
            "datefudge '2026-01-01' make test",
        ))

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe("date -s '2026-01-01'")
        with self.assertRaises(PolicyError):
            assert_command_safe("timedatectl set-ntp false")

    def test_leitura_permitidos(self):
        self.assert_permitidos((
            "date",
            "date -u +%F",
            "date -d 20260101 +%F",
            "date -d '2026-01-01' +%s",
            "date --help",
            "git log --date=short -s",
            "timedatectl status",
            "timedatectl show",
            "hwclock --show",
            "ntpdate -q pool.exemplo.invalid",
            "sntp exemplo.invalid",
            "chronyc tracking",
            "chronyc sources",
            "w32tm /query /status",
            "Get-Date",
            "systemsetup -getusingnetworktime",
            "adjtimex --print",
            "faketime --help",
        ))

    def test_composto_bloqueado(self):
        self.assert_bloqueados((
            "echo ok && date -s '2026-01-01'",
            "echo ok; timedatectl set-time '2026-01-01 00:00:00'",
        ))


if __name__ == "__main__":
    unittest.main()
