"""Regressões 2026-12-22: hospedeiro git fora do gh sem aprovação.

Sonda local provou que passavam sem aprovação: glab mr merge,
glab release create, glab ci run, glab repo delete, tea pr merge,
tea releases create e hub pull-request/release — merge, release e
escrita remota sem revisão só por trocar a CLI. Leitura e MR/PR
draft seguem permitidos. Só nomes fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoHospedeiroGitTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_glab_merge_release_bloqueados(self):
        self.assert_bloqueados((
            "glab mr merge 12",
            "glab mr approve 12",
            "glab mr create --title ficticio",
            "glab release create v0.0.0-ficticio",
            "glab release delete v0.0.0-ficticio",
        ))

    def test_glab_escrita_remota_bloqueada(self):
        self.assert_bloqueados((
            "glab issue close 3",
            "glab issue create --title ficticio",
            "glab ci run",
            "glab repo delete ficticio/app",
            "glab snippet create nota.txt",
        ))

    def test_glab_credencial_variavel_bloqueados(self):
        self.assert_bloqueados((
            "glab auth login",
            "glab auth logout",
            "glab variable set FICTICIO valor-ficticio",
            "glab variable delete FICTICIO",
        ))

    def test_tea_bloqueado(self):
        self.assert_bloqueados((
            "tea pr merge 12",
            "tea pr create --title ficticio",
            "tea releases create --tag v0.0.0-ficticio",
            "tea issues close 3",
            "tea login add",
        ))

    def test_hub_bloqueado(self):
        self.assert_bloqueados((
            "hub pull-request -m ficticio",
            "hub release create v0.0.0-ficticio",
            "hub fork",
        ))

    def test_leitura_e_draft_permitidos_e_perigoso_bloqueado(self):
        for command in (
            "glab mr list",
            "glab mr view 12",
            "glab mr create --draft --title ficticio",
            "glab release list",
            "glab ci list",
            "glab auth status",
            "tea pr list",
            "tea releases list",
            "hub pr list",
            "glab mr merge --help",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)
        with self.assertRaises(PolicyError):
            assert_command_safe("glab mr merge 12")


if __name__ == "__main__":
    unittest.main()
