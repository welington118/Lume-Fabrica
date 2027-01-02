"""Regressões 2026-12-22: mutação DNS/domínio sem aprovação.

Sonda local provou que passavam sem aprovação: aws route53
change-resource-record-sets, registro/transferência/renovação de
domínio (gasto), gcloud dns record-sets update/import/transaction
execute, az network dns add-record, flarectl dns/zone create e
hcloud zone rrset add-records — aponta domínio real para outro
destino ou cobra registro sem revisão. Leitura segue permitida.
Só nomes fictícios (.invalid, 192.0.2.0/24 de documentação).
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoDnsDominioTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_route53_bloqueado(self):
        self.assert_bloqueados((
            "aws route53 change-resource-record-sets "
            "--hosted-zone-id Z1 --change-batch file://x.json",
            "aws route53 create-hosted-zone --name exemplo.invalid "
            "--caller-reference 1",
            "aws route53 delete-hosted-zone --id Z1",
        ))

    def test_registro_dominio_bloqueado(self):
        self.assert_bloqueados((
            "aws route53domains register-domain "
            "--domain-name exemplo.invalid",
            "aws route53domains transfer-domain "
            "--domain-name exemplo.invalid",
            "aws route53domains renew-domain "
            "--domain-name exemplo.invalid --duration-in-years 1",
        ))

    def test_gcloud_dns_bloqueado(self):
        self.assert_bloqueados((
            "gcloud dns record-sets update www.exemplo.invalid "
            "--zone=z --type=A --rrdatas=192.0.2.2",
            "gcloud dns record-sets import zona.txt --zone=z",
            "gcloud dns record-sets transaction execute --zone=z",
            "gcloud dns managed-zones create z "
            "--dns-name=exemplo.invalid.",
        ))

    def test_az_doctl_bloqueados(self):
        self.assert_bloqueados((
            "az network dns record-set a add-record -g rg "
            "-z exemplo.invalid -n www -a 192.0.2.1",
            "az network dns zone create -g rg -n exemplo.invalid",
            "doctl compute domain records create exemplo.invalid "
            "--record-type A --record-name www "
            "--record-data 192.0.2.1",
        ))

    def test_outros_provedores_bloqueados(self):
        self.assert_bloqueados((
            "flarectl dns create --zone exemplo.invalid --name www "
            "--type A --content 192.0.2.1",
            "flarectl zone create --zone exemplo.invalid",
            "hcloud zone rrset add-records exemplo.invalid www "
            "--type A --record 192.0.2.1",
            "linode-cli domains records-create 1 --type A "
            "--name www --target 192.0.2.1",
            "vultr-cli dns record create exemplo.invalid -t A "
            "-n www -d 192.0.2.1",
        ))

    def test_leitura_permitida_e_perigoso_bloqueado(self):
        for command in (
            "aws route53 list-hosted-zones",
            "aws route53 list-resource-record-sets "
            "--hosted-zone-id Z1",
            "gcloud dns record-sets list --zone=z",
            "az network dns record-set list -g rg "
            "-z exemplo.invalid",
            "doctl compute domain list",
            "flarectl dns list --zone exemplo.invalid",
            "hcloud zone list",
            "linode-cli domains list",
            "vultr-cli dns list",
            "dig www.exemplo.invalid",
            "nslookup exemplo.invalid",
            "aws route53 change-resource-record-sets --help",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)
        with self.assertRaises(PolicyError):
            assert_command_safe(
                "aws route53 change-resource-record-sets "
                "--hosted-zone-id Z1 --change-batch file://x.json")


if __name__ == "__main__":
    unittest.main()
