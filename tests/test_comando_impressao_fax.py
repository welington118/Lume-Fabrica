"""Regressões 2026-12-22: impressão física/fax.

Sonda local provou que passavam sem aprovação: lp/lpr de
documento, lpadmin criando impressora de rede, cancel -a,
cupsctl --remote-admin, cupsenable e sendfax — imprime papel
(pode ser documento sensível), envia fax p/ terceiro, gasta
papel/toner ou expõe o serviço de impressão sem revisão.
Leitura (lpstat, lpq, lpoptions -l) e --help seguem permitidos.
Só nomes/endereços fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoImpressaoFaxTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def assert_permitidos(self, commands):
        for command in commands:
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_imprimir_bloqueados(self):
        self.assert_bloqueados((
            "lp relatorio.pdf",
            "lp -d impressora-exemplo relatorio.pdf",
            "lpr -P impressora-exemplo relatorio.pdf",
            "cat relatorio.txt | lpr",
        ))

    def test_admin_cups_bloqueados(self):
        self.assert_bloqueados((
            "lpadmin -p nova -E -v socket://192.0.2.10",
            "lpadmin -x impressora-exemplo",
            "cupsctl --remote-admin",
            "cupsenable impressora-exemplo",
            "cupsdisable impressora-exemplo",
            "lpmove impressora-exemplo-1 outra-exemplo",
        ))

    def test_fila_bloqueados(self):
        self.assert_bloqueados((
            "cancel -a",
            "cancel impressora-exemplo-42",
            "lpoptions -d impressora-exemplo",
        ))

    def test_fax_bloqueados(self):
        self.assert_bloqueados((
            "sendfax -d 0000000000 relatorio.pdf",
            "efax -d /dev/ttyUSB0 relatorio.ps",
        ))

    def test_windows_bloqueados(self):
        self.assert_bloqueados((
            "Get-Content relatorio.txt | Out-Printer",
            "Add-Printer -Name Exemplo",
            "Remove-Printer -Name Exemplo",
        ))

    def test_leitura_permitidos(self):
        self.assert_permitidos((
            "lpstat -p",
            "lpstat -o",
            "lpq",
            "lpoptions -l",
            "cupsctl",
            "lp --help",
            "lpr --help",
            "sendfax --help",
            "Get-Printer",
        ))


if __name__ == "__main__":
    unittest.main()
