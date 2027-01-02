"""Regressões 2026-12-22: agendamento futuro e agenda sincronizada.

Sonda local provou que passavam sem aprovação: at/batch
agendando execução p/ depois, khal/gcalcli criando ou
apagando compromisso e vdirsyncer sync sincronizando
calendário/contatos (propagando exclusões). Leitura
(atq, at -l, khal list, gcalcli agenda) e --help seguem
permitidos. Só nomes fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoAgendamentoAgendaTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def assert_permitidos(self, commands):
        for command in commands:
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_at_bloqueados(self):
        self.assert_bloqueados((
            "at 03:00 -f tarefa-ficticia.sh",
            "at now + 1 hour -f tarefa-ficticia.sh",
            "echo ./tarefa-ficticia.sh | at 23:59",
            "sudo at 03:00 -f tarefa-ficticia.sh",
        ))

    def test_batch_atrm_bloqueados(self):
        self.assert_bloqueados((
            "batch -f tarefa-ficticia.sh",
            "echo ./tarefa-ficticia.sh | batch",
            "atrm 12",
        ))

    def test_khal_bloqueados(self):
        self.assert_bloqueados((
            "khal new amanha 10:00 reuniao-ficticia",
            "khal edit reuniao-ficticia",
            "khal import eventos-ficticios.ics",
        ))

    def test_gcalcli_bloqueados(self):
        self.assert_bloqueados((
            "gcalcli add --title reuniao-ficticia",
            "gcalcli quick 'reuniao ficticia amanha'",
            "gcalcli delete reuniao-ficticia",
            "gcalcli import eventos-ficticios.ics",
        ))

    def test_sincronizacao_bloqueados(self):
        self.assert_bloqueados((
            "vdirsyncer sync",
            "vdirsyncer metasync",
            "vdirsyncer repair calendario-ficticio",
            "calcurse --add 'reuniao ficticia'",
            "calcurse --import eventos-ficticios.ics",
        ))

    def test_leitura_permitidos(self):
        self.assert_permitidos((
            "atq",
            "at -l",
            "at -c 12",
            "at --help",
            "batch --help",
            "khal list",
            "khal search reuniao-ficticia",
            "khal new --help",
            "gcalcli agenda",
            "gcalcli list",
            "vdirsyncer sync --help",
            "calcurse --help",
        ))


if __name__ == "__main__":
    unittest.main()
