"""Regressões 2026-12-22: serviço/processo/energia sem aprovação.

Sonda local provou que passavam sem aprovação: taskkill /F,
sc stop/delete/config, net stop/start <serviço>, cmdlets
Stop-/Restart-/Set-/Remove-Service, Stop-Process -Force,
Restart-/Stop-Computer, rc-update del, sv stop/down (runit),
s6-svc -d, supervisorctl stop/shutdown, pm2 delete/kill,
forever stopall, init/telinit 0 e loginctl
poweroff/terminate-user — derruba serviço/processo ou desliga
a máquina só por trocar o systemctl/service/kill -9 já
bloqueados pela CLI do outro sistema. Leitura e --help seguem
permitidos. Só nomes fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoServicoProcessoEnergiaTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_windows_servico_processo_bloqueados(self):
        self.assert_bloqueados((
            "taskkill /IM exemplo.exe /F",
            "taskkill /PID 1234 /F",
            "sc stop Exemplo",
            "sc.exe delete Exemplo",
            "sc config Exemplo start= disabled",
            "net stop Exemplo",
            "net start Exemplo",
        ))

    def test_powershell_bloqueados(self):
        self.assert_bloqueados((
            "Stop-Service -Name Exemplo -Force",
            "Restart-Service Exemplo",
            "Set-Service Exemplo -StartupType Disabled",
            "Remove-Service Exemplo",
            "Stop-Process -Name exemplo -Force",
            "Restart-Computer -Force",
            "Stop-Computer -Force",
        ))

    def test_supervisor_alternativo_bloqueados(self):
        self.assert_bloqueados((
            "rc-update del exemplo",
            "sv stop exemplo",
            "sv down exemplo",
            "s6-svc -d /run/service/exemplo",
            "supervisorctl stop exemplo",
            "supervisorctl shutdown",
            "pm2 delete exemplo",
            "pm2 kill",
            "forever stopall",
        ))

    def test_energia_sessao_bloqueados(self):
        self.assert_bloqueados((
            "init 0",
            "telinit 6",
            "sudo init 0",
            "loginctl poweroff",
            "loginctl terminate-user exemplo",
            "loginctl kill-session 3",
        ))

    def test_leitura_help_permitidos(self):
        for command in (
            "tasklist",
            "sc query Exemplo",
            "sc queryex Exemplo",
            "net start",
            "Get-Service Exemplo",
            "Get-Process exemplo",
            "supervisorctl status",
            "pm2 list",
            "forever list",
            "loginctl list-sessions",
            "sv status exemplo",
            "taskkill --help",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe("taskkill /IM exemplo.exe /F")
        with self.assertRaises(PolicyError):
            assert_command_safe("Stop-Service Exemplo")


if __name__ == "__main__":
    unittest.main()
