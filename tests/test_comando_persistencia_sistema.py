"""Regressões 2026-12-22: persistência/configuração do sistema sem aprovação.

Sonda local provou que passavam sem aprovação: schtasks
/create|/delete|/change|/run (Windows), launchctl
load/unload/bootstrap/bootout/enable/disable (macOS), reg
add/delete/import (registro Windows), defaults write/delete
(preferências macOS), pmset -a/-b/-c (energia macOS) e
systemd-run — instala agendamento/persistência ou altera
configuração do sistema só por trocar o crontab/systemctl já
bloqueados pela CLI do outro sistema. Leitura e --help seguem
permitidos. Só nomes fictícios, sem sistema real alterado.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoPersistenciaSistemaTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_schtasks_bloqueados(self):
        self.assert_bloqueados((
            "schtasks /create /tn Exemplo /tr calc /sc daily",
            "schtasks /delete /tn Exemplo /f",
            "schtasks /change /tn Exemplo /disable",
            "schtasks /run /tn Exemplo",
        ))

    def test_launchctl_bloqueados(self):
        self.assert_bloqueados((
            "launchctl load ~/Library/LaunchAgents/exemplo.plist",
            "launchctl unload ~/Library/LaunchAgents/exemplo.plist",
            "launchctl bootstrap gui/501 exemplo.plist",
            "launchctl bootout gui/501/com.exemplo.agente",
            "launchctl disable gui/501/com.exemplo.agente",
        ))

    def test_reg_defaults_bloqueados(self):
        self.assert_bloqueados((
            r"reg add HKCU\Software\Exemplo /v X /d 1 /f",
            r"reg delete HKCU\Software\Exemplo /f",
            "reg import exemplo.reg",
            "defaults write com.exemplo Chave -bool true",
            "defaults delete com.exemplo Chave",
        ))

    def test_pmset_systemd_run_bloqueados(self):
        self.assert_bloqueados((
            "pmset -a sleep 0",
            "pmset -b displaysleep 5",
            "systemd-run --unit=exemplo /bin/true",
            "systemd-run --user /bin/true",
        ))

    def test_leitura_help_permitidos(self):
        for command in (
            "schtasks /query /tn Exemplo",
            "launchctl list",
            "launchctl print gui/501/com.exemplo.agente",
            r"reg query HKCU\Software\Exemplo",
            "defaults read com.exemplo",
            "pmset -g",
            "pmset -g batt",
            "schtasks /create --help",
            "systemd-run --help",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe("schtasks /create /tn Exemplo /tr calc /sc daily")
        with self.assertRaises(PolicyError):
            assert_command_safe("launchctl unload exemplo.plist")


if __name__ == "__main__":
    unittest.main()
