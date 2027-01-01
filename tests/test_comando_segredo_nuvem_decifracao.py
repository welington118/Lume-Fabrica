"""Regressões 2026-12-22: segredo em cofre de nuvem/decifração.

Sonda local provou que passavam sem aprovação: vault kv
get/read, aws secretsmanager get-secret-value, aws ssm
get-parameter --with-decryption, aws/gcloud kms decrypt,
az keyvault secret show, gcloud secrets versions access,
sops -d/--decrypt, age -d, ansible-vault decrypt/view,
git-crypt unlock/export-key, gopass show, doppler/infisical
secrets get/download/export, chamber read e teller show —
lê/decifra credencial guardada sem revisão, só por trocar o
cofre local já bloqueado pelo da nuvem/arquivo cifrado.
Listagem de nomes, status, cifrar (sops -e/age -e) e
--help/--version seguem permitidos. Só nomes fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoSegredoNuvemDecifracaoTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_vault_gopass_bloqueados(self):
        self.assert_bloqueados((
            "vault kv get secret/exemplo",
            "vault kv put secret/exemplo valor=1",
            "vault read secret/exemplo",
            "vault token create",
            "gopass show exemplo/conta",
        ))

    def test_aws_az_gcloud_bloqueados(self):
        self.assert_bloqueados((
            "aws secretsmanager get-secret-value --secret-id exemplo",
            "aws ssm get-parameter --name /exemplo --with-decryption",
            "aws kms decrypt --ciphertext-blob fileb://exemplo",
            "az keyvault secret show --name exemplo",
            "gcloud secrets versions access latest --secret=exemplo",
            "gcloud kms decrypt --ciphertext-file=exemplo",
        ))

    def test_decifracao_arquivo_bloqueados(self):
        self.assert_bloqueados((
            "sops -d segredo.yaml",
            "sops --decrypt segredo.yaml",
            "age -d -i chave.txt segredo.age",
            "ansible-vault decrypt segredo.yml",
            "ansible-vault view segredo.yml",
            "git-crypt unlock",
            "git-crypt export-key chave-exemplo",
        ))

    def test_gerenciadores_bloqueados(self):
        self.assert_bloqueados((
            "doppler secrets get EXEMPLO",
            "doppler secrets download",
            "doppler secrets set EXEMPLO=1",
            "infisical export",
            "infisical secrets get EXEMPLO",
            "chamber read exemplo chave",
            "teller show",
        ))

    def test_listagem_cifrar_help_permitidos(self):
        for command in (
            "vault kv list secret/",
            "vault status",
            "aws secretsmanager list-secrets",
            "aws ssm get-parameter --name /exemplo",
            "gcloud secrets list",
            "az keyvault secret list --vault-name exemplo",
            "sops -e segredo.yaml",
            "sops --version",
            "age -e -r exemplo segredo.txt",
            "ansible-vault encrypt segredo.yml",
            "ansible-vault --help",
            "doppler --version",
            "infisical --version",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe("vault kv get secret/exemplo")
        with self.assertRaises(PolicyError):
            assert_command_safe("sops -d segredo.yaml")


if __name__ == "__main__":
    unittest.main()
