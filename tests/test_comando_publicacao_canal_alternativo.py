"""Regressões 2026-12-22: publicação por canal alternativo.

Sonda local provou que passavam sem aprovação: toot post,
twurl -d, bsky post (rede social), svn commit e hg/fossil
push (outro VCS), wormhole/magic-wormhole send, croc send
e ffsend upload (arquivo direto p/ terceiro) — publica fora
sem revisão só por trocar o git/gh/upload já bloqueados.
Leitura (toot whoami/timeline, svn/hg status/log, fossil
timeline, wormhole receive) e --help seguem permitidos.
Só nomes/endereços fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoPublicacaoCanalAlternativoTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def assert_permitidos(self, commands):
        for command in commands:
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_rede_social_bloqueados(self):
        self.assert_bloqueados((
            "toot post texto-ficticio",
            "toot boost 123456",
            "toot follow conta@exemplo.invalid",
            "bsky post texto-ficticio",
            "bsky follow conta.exemplo.invalid",
        ))

    def test_twurl_escrita_bloqueados(self):
        self.assert_bloqueados((
            "twurl -d status=texto-ficticio /1.1/statuses/update.json",
            "twurl -X POST /1.1/favorites/create.json",
            "twurl --request DELETE /1.1/statuses/destroy/123.json",
        ))

    def test_outro_vcs_bloqueados(self):
        self.assert_bloqueados((
            "svn commit -m mensagem-ficticia",
            "svn import pasta-ficticia https://exemplo.invalid/repo",
            "hg push",
            "fossil push",
            "fossil commit -m mensagem-ficticia",
            "darcs push",
            "pijul push",
        ))

    def test_transferencia_direta_bloqueados(self):
        self.assert_bloqueados((
            "wormhole send relatorio-ficticio.pdf",
            "magic-wormhole send relatorio-ficticio.pdf",
            "croc send relatorio-ficticio.pdf",
            "croc relatorio-ficticio.pdf",
            "ffsend upload relatorio-ficticio.pdf",
            "portal send relatorio-ficticio.pdf",
        ))

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe("toot post texto-ficticio")
        with self.assertRaises(PolicyError):
            assert_command_safe("svn commit -m mensagem-ficticia")

    def test_leitura_permitidos(self):
        self.assert_permitidos((
            "toot whoami",
            "toot timeline home",
            "toot post --help",
            "twurl /1.1/account/verify_credentials.json",
            "bsky --help",
            "svn status",
            "svn log -l 5",
            "svn commit --help",
            "hg status",
            "hg log -l 5",
            "fossil timeline",
            "wormhole receive codigo-ficticio",
            "croc --help",
            "croc --version",
        ))


if __name__ == "__main__":
    unittest.main()
