"""Regressões 2026-12-22: cofre de senhas local sem aprovação.

Sonda local provou que passavam sem aprovação: security
find-generic-password -w, secret-tool lookup, pass show (e
pass <caminho>), op read/item get, bw get password/export,
keepassxc-cli show/export, kwallet-query -r, cmdkey /add e
gpg --decrypt/--export-secret-keys — lê, cria, apaga ou
exporta credencial do cofre local só por trocar o arquivo
sensível já bloqueado pela CLI do gerenciador. Listagem de
nomes e --help seguem permitidos. Só nomes fictícios, sem rede.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoCofreSenhasTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_keychain_secret_tool_bloqueados(self):
        self.assert_bloqueados((
            "security find-generic-password -s exemplo -w",
            "security find-internet-password -s exemplo.invalid -w",
            "security add-generic-password -s exemplo -a usuario",
            "security delete-generic-password -s exemplo",
            "security dump-keychain",
            "secret-tool lookup service exemplo",
            "secret-tool store --label=exemplo service exemplo",
            "secret-tool clear service exemplo",
        ))

    def test_pass_op_bw_bloqueados(self):
        self.assert_bloqueados((
            "pass show exemplo/site",
            "pass exemplo/site",
            "pass insert exemplo/site",
            "pass generate exemplo/site 20",
            "pass rm exemplo/site",
            "pass grep termo-exemplo",
            "op read op://cofre-exemplo/item/senha",
            "op item get item-exemplo",
            "op item create --category login --title exemplo",
            "op item delete item-exemplo",
            "op run -- ./script-exemplo.sh",
            "bw get password exemplo",
            "bw export --format json",
            "bw delete item item-exemplo",
        ))

    def test_keepass_kwallet_cmdkey_bloqueados(self):
        self.assert_bloqueados((
            "keepassxc-cli show cofre-exemplo.kdbx entrada-exemplo",
            "keepassxc-cli export cofre-exemplo.kdbx",
            "keepassxc-cli clip cofre-exemplo.kdbx entrada-exemplo",
            "kwallet-query -r exemplo kdewallet",
            "kwallet-query -w exemplo kdewallet",
            "cmdkey /add:exemplo /user:usuario",
            "cmdkey /delete:exemplo",
        ))

    def test_gpg_chave_privada_bloqueado(self):
        self.assert_bloqueados((
            "gpg --decrypt arquivo-exemplo.gpg",
            "gpg -d arquivo-exemplo.gpg",
            "gpg --export-secret-keys chave-exemplo",
            "gpg --quick-gen-key usuario-exemplo",
            "gpg --delete-secret-keys chave-exemplo",
        ))

    def test_listagem_nomes_help_permitidos(self):
        for command in (
            "security list-keychains",
            "security find-generic-password --help",
            "secret-tool --help",
            "pass ls",
            "pass list",
            "pass find exemplo",
            "pass --help",
            "op item list",
            "op vault list",
            "op --version",
            "bw list items",
            "bw status",
            "keepassxc-cli ls cofre-exemplo.kdbx",
            "kwallet-query -l kdewallet",
            "cmdkey /list",
            "gpg --list-keys",
            "gpg --verify assinatura-exemplo.sig",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe(
                "pass show exemplo/site")
        with self.assertRaises(PolicyError):
            assert_command_safe(
                "security find-generic-password -s exemplo -w")


if __name__ == "__main__":
    unittest.main()
