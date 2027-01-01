"""Regressões 2026-12-22: retirada/transferência de pacote sem aprovação.

Sonda local provou que passavam sem aprovação: npm
unpublish/deprecate/owner/access/dist-tag, cargo yank/owner, gem
yank/owner e nuget delete — apaga/deprecia versão publicada ou
transfere a propriedade sem revisão. Leitura segue permitida.
Só nomes fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoRetiradaPacoteTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_retirada_npm_bloqueada(self):
        self.assert_bloqueados((
            "npm unpublish pacote-ficticio@1.0.0 --force",
            "npm deprecate pacote-ficticio 'use outro'",
            "npm dist-tag add pacote-ficticio@2.0.0 latest",
            "npm dist-tag rm pacote-ficticio latest",
        ))

    def test_dono_acesso_npm_bloqueados(self):
        self.assert_bloqueados((
            "npm owner add usuario-ficticio pacote-ficticio",
            "npm owner rm usuario-ficticio pacote-ficticio",
            "npm access grant read-write equipe-ficticia pacote-ficticio",
            "npm access revoke equipe-ficticia pacote-ficticio",
            "npm access set status=public pacote-ficticio",
        ))

    def test_cargo_bloqueado(self):
        self.assert_bloqueados((
            "cargo yank --vers 1.0.0 pacote-ficticio",
            "cargo yank --vers 1.0.0 --undo pacote-ficticio",
            "cargo owner --add usuario-ficticio pacote-ficticio",
            "cargo owner --remove usuario-ficticio pacote-ficticio",
        ))

    def test_gem_nuget_bloqueados(self):
        self.assert_bloqueados((
            "gem yank pacote-ficticio -v 1.0.0",
            "gem owner pacote-ficticio --add usuario@exemplo.invalid",
            "gem owner pacote-ficticio --remove usuario@exemplo.invalid",
            "nuget delete PacoteFicticio 1.0.0",
            "dotnet nuget delete PacoteFicticio 1.0.0",
        ))

    def test_leitura_permitida(self):
        for command in (
            "npm view pacote-ficticio",
            "npm owner ls pacote-ficticio",
            "npm access list packages",
            "npm dist-tag ls pacote-ficticio",
            "cargo search pacote-ficticio",
            "cargo owner pacote-ficticio",
            "gem list pacote-ficticio",
            "gem owner pacote-ficticio",
            "npm unpublish --help",
            "cargo yank --help",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe(
                "npm unpublish pacote-ficticio@1.0.0 --force")


if __name__ == "__main__":
    unittest.main()
