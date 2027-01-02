"""Regressões 2026-12-22: entrada sintética/automação de GUI.

Sonda local provou que passavam sem aprovação: xdotool
type/key/mousemove click, ydotool type, wtype, cliclick,
dotool e osascript com keystroke — digita e clica na sessão
do usuário, podendo confirmar diálogos (inclusive de
aprovação) no lugar dele, sem revisão. Leitura (xdotool
search/getmouselocation) e --help/--version seguem
permitidos. Só nomes fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoEntradaSinteticaTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_xdotool_bloqueados(self):
        self.assert_bloqueados((
            "xdotool type exemplo",
            "xdotool key Return",
            "xdotool keydown ctrl",
            "xdotool mousemove 100 100 click 1",
            "xdotool search exemplo windowactivate",
            "xdotool windowclose 12345",
        ))

    def test_ydotool_wtype_bloqueados(self):
        self.assert_bloqueados((
            "ydotool type exemplo",
            "ydotool key 28:1 28:0",
            "ydotool mousemove 100 100",
            "wtype exemplo",
            "wtype -k Return",
        ))

    def test_cliclick_dotool_bloqueados(self):
        self.assert_bloqueados((
            "cliclick c:100,100",
            "cliclick t:exemplo",
            "dotool",
        ))

    def test_osascript_sendkeys_bloqueados(self):
        self.assert_bloqueados((
            "osascript -e 'tell application \"System Events\" "
            "to keystroke \"exemplo\"'",
            "osascript -e 'tell application \"System Events\" "
            "to key code 36'",
            "[System.Windows.Forms.SendKeys]::SendWait('exemplo')",
        ))

    def test_leitura_help_permitidos(self):
        for command in (
            "xdotool search exemplo",
            "xdotool getmouselocation",
            "xdotool --help",
            "ydotool --help",
            "wtype --help",
            "cliclick --help",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe("xdotool type exemplo")
        with self.assertRaises(PolicyError):
            assert_command_safe("wtype exemplo")


if __name__ == "__main__":
    unittest.main()
