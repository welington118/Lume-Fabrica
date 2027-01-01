"""Regressões 2026-12-22: apagamento de log/auditoria sem aprovação.

Sonda local provou que passavam sem aprovação: journalctl
--vacuum-time/--vacuum-size/--vacuum-files/--rotate, auditctl
-e 0/-D/--delete-all, augenrules --load, logrotate --force (e a
invocação comum), wevtutil cl/clear-log, Clear-EventLog,
auditpol /clear, log erase --all, systemd-tmpfiles
--clean/--remove/--purge e rm /var/log/<arquivo> — apaga o
registro do que foi feito ou desliga a auditoria, contra a
regra de não apagar relatórios/logs/evidências. Leitura
(journalctl -u/--disk-usage, auditctl -l/-s, logrotate
--debug, wevtutil qe/gli, Get-EventLog, auditpol /get, log
show, rm local) e --help seguem permitidos. Só nomes fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoLogAuditoriaTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def assert_permitidos(self, commands):
        for command in commands:
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_journalctl_bloqueados(self):
        self.assert_bloqueados((
            "journalctl --vacuum-time=1s",
            "journalctl --vacuum-size=1M",
            "journalctl --vacuum-files=1",
            "journalctl --rotate",
            "systemd-journalctl --vacuum-time=1d",
            "journalctl --setup-keys",
        ))

    def test_auditoria_bloqueados(self):
        self.assert_bloqueados((
            "auditctl -e 0",
            "auditctl -e 2",
            "auditctl -D",
            "auditctl --delete-all",
            "auditctl -a always,exit -F arch=b64 -S execve",
            "auditctl -W /etc/ficticio -p wa",
            "augenrules --load",
            "augenrules",
        ))

    def test_logrotate_tmpfiles_bloqueados(self):
        self.assert_bloqueados((
            "logrotate --force /etc/logrotate.conf",
            "logrotate -f /etc/logrotate.d/ficticio",
            "logrotate /etc/logrotate.conf",
            "systemd-tmpfiles --clean",
            "systemd-tmpfiles --remove",
            "systemd-tmpfiles --purge",
        ))

    def test_outro_so_e_rm_bloqueados(self):
        self.assert_bloqueados((
            "wevtutil cl Security",
            "wevtutil clear-log System",
            "Clear-EventLog -LogName Security",
            "Remove-EventLog -LogName Ficticio",
            "auditpol /clear /y",
            "auditpol /set /subcategory:Ficticio /success:disable",
            "log erase --all",
            "rm /var/log/ficticio.log",
            "rm /var/audit/audit.log",
        ))

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe("journalctl --vacuum-time=1s")
        with self.assertRaises(PolicyError):
            assert_command_safe("logrotate --force /etc/logrotate.conf")

    def test_leitura_permitidos(self):
        self.assert_permitidos((
            "journalctl -u ficticio --since today",
            "journalctl --disk-usage",
            "journalctl --vacuum-time=1s --help",
            "auditctl -l",
            "auditctl -s",
            "augenrules --check",
            "logrotate --debug /etc/logrotate.conf",
            "logrotate -d /etc/logrotate.conf",
            "wevtutil qe Security /c:5",
            "wevtutil gli Security",
            "Get-EventLog -LogName Security -Newest 5",
            "auditpol /get /category:*",
            "log show --last 1h",
            "systemd-tmpfiles --cat-config",
            "rm build/app.log",
            "rm /tmp/saida-ficticia.log",
        ))


if __name__ == "__main__":
    unittest.main()
