"""Regressões 2026-12-22: conta/privilégio por CLI de outro SO sem aprovação.

Sonda local provou que passavam sem aprovação: gpasswd/chpasswd,
dscl -create/-delete/-passwd, sysadminctl -addUser/-deleteUser e
dseditgroup -o edit (macOS), net user /add|/delete e com senha,
net localgroup administrators /add e net accounts /minpwlen
(Windows), pw useradd/userdel/groupmod (FreeBSD) e cmdlets
New-/Remove-/Set-/Enable-/Rename-LocalUser e
Add-LocalGroupMember (PowerShell) — cria/apaga conta, troca
senha ou concede privilégio só por trocar o useradd/usermod/
passwd já bloqueados pela CLI do outro sistema. Leitura e
--help seguem permitidos. Só nomes fictícios, nenhuma conta real.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoContaPrivilegioTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_gpasswd_chpasswd_bloqueados(self):
        self.assert_bloqueados((
            "gpasswd -a exemplo sudo",
            "gpasswd -d exemplo sudo",
            "chpasswd",
        ))

    def test_macos_bloqueados(self):
        self.assert_bloqueados((
            "dscl . -create /Users/exemplo",
            "dscl . -delete /Users/exemplo",
            "dscl . -passwd /Users/exemplo",
            "sysadminctl -addUser exemplo",
            "sysadminctl -deleteUser exemplo",
            "dseditgroup -o edit -a exemplo -t user admin",
            "security authorizationdb write com.exemplo allow",
        ))

    def test_windows_net_bloqueados(self):
        self.assert_bloqueados((
            "net user exemplo /add",
            "net user exemplo /delete",
            "net user exemplo senha-ficticia",
            "net user exemplo /active:no",
            "net localgroup administrators exemplo /add",
            "net accounts /minpwlen:0",
        ))

    def test_freebsd_powershell_bloqueados(self):
        self.assert_bloqueados((
            "pw useradd exemplo",
            "pw userdel exemplo",
            "pw groupmod wheel -m exemplo",
            "New-LocalUser exemplo",
            "Remove-LocalUser exemplo",
            "Enable-LocalUser exemplo",
            "Rename-LocalUser exemplo exemplo2",
            "Add-LocalGroupMember -Group Administrators -Member exemplo",
        ))

    def test_leitura_help_permitidos(self):
        for command in (
            "id exemplo",
            "getent passwd exemplo",
            "dscl . -read /Users/exemplo",
            "dscl . -list /Users",
            "net user exemplo",
            "net localgroup administrators",
            "Get-LocalUser exemplo",
            "gpasswd --help",
            "dscl . -create --help",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe("net user exemplo /add")
        with self.assertRaises(PolicyError):
            assert_command_safe("dscl . -create /Users/exemplo")


if __name__ == "__main__":
    unittest.main()
