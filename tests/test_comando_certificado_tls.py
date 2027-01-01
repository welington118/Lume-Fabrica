"""Regressões 2026-12-22: certificado TLS / CA sem aprovação.

Sonda local provou que passavam sem aprovação: certbot
certonly/revoke/delete, acme.sh --issue/--deploy, mkcert
-install e mkcert <domínio>, lego run, step ca certificate,
step certificate create, cfssl gencert e openssl req -x509
-newkey — emite/revoga certificado, instala CA local
confiável ou cria chave de assinatura só por trocar o
keytool/ssh-keygen já bloqueados pelo cliente ACME/CA.
Leitura (certbot certificates, acme.sh --list, mkcert
-CAROOT, step certificate inspect, openssl x509 -text) e
--help seguem permitidos. Só nomes/endereços fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoCertificadoTlsTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def assert_permitidos(self, commands):
        for command in commands:
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_certbot_bloqueados(self):
        self.assert_bloqueados((
            "certbot certonly --dns-exemplo -d exemplo.invalid",
            "certbot revoke --cert-path certificado-ficticio.pem",
            "certbot delete --cert-name exemplo.invalid",
            "certbot renew",
            "certbot register -m conta@exemplo.invalid",
            "certbot -d exemplo.invalid --nginx",
        ))

    def test_acme_mkcert_bloqueados(self):
        self.assert_bloqueados((
            "acme.sh --issue -d exemplo.invalid --dns dns_exemplo",
            "acme.sh --deploy -d exemplo.invalid --deploy-hook exemplo",
            "acme.sh --install-cert -d exemplo.invalid",
            "acme.sh --revoke -d exemplo.invalid",
            "mkcert -install",
            "mkcert exemplo.invalid",
            "mkcert -uninstall",
        ))

    def test_lego_step_bloqueados(self):
        self.assert_bloqueados((
            "lego --email conta@exemplo.invalid "
            "--domains exemplo.invalid run",
            "lego --domains exemplo.invalid renew",
            "step ca certificate exemplo.invalid "
            "certificado.crt chave.key",
            "step ca revoke numero-serie-ficticio",
            "step certificate create exemplo.invalid "
            "certificado.crt chave.key",
            "step certificate sign csr-ficticia.csr ca-ficticia.crt",
        ))

    def test_cfssl_openssl_bloqueados(self):
        self.assert_bloqueados((
            "cfssl gencert -ca ca-ficticia.pem csr-ficticia.json",
            "cfssl initca csr-ficticia.json",
            "openssl req -x509 -newkey rsa:2048 "
            "-keyout chave.key -out certificado.crt",
            "openssl ca -in csr-ficticia.csr -out certificado.crt",
            "openssl x509 -req -in csr-ficticia.csr "
            "-signkey chave.key -out certificado.crt",
        ))

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe("certbot certonly -d exemplo.invalid")
        with self.assertRaises(PolicyError):
            assert_command_safe("mkcert -install")

    def test_leitura_permitidos(self):
        self.assert_permitidos((
            "certbot certificates",
            "certbot certonly --help",
            "certbot --help",
            "acme.sh --list",
            "acme.sh --help",
            "mkcert -CAROOT",
            "mkcert -help",
            "lego --help",
            "lego list",
            "step certificate inspect certificado.crt",
            "step certificate verify certificado.crt",
            "cfssl --help",
            "openssl x509 -in certificado.crt -text -noout",
            "openssl req -in csr-ficticia.csr -text -noout",
            "openssl version",
        ))


if __name__ == "__main__":
    unittest.main()
