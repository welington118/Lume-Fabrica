"""Regressões 2026-12-22: confiança/instalação do sistema sem aprovação.

Sonda local provou que passavam sem aprovação: security
add-trusted-cert/delete-certificate/import (macOS), certutil
-addstore/-delstore (Windows) e certutil -A/-D/-M (NSS),
update-ca-certificates, trust anchor, softwareupdate -i,
scoop/apk/pkg/dpkg/rpm/nix-env/guix/port install, emerge
<pacote>, dism /Enable-Feature, Enable-WindowsOptionalFeature
e Install-Module — instala CA raiz (MITM), apaga certificado
ou instala/atualiza o sistema só por trocar o apt/brew/winget
já bloqueados pela CLI alternativa. Leitura e --help seguem
permitidos. Só nomes fictícios, nenhum certificado real.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoConfiancaInstalacaoSistemaTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_certificado_confianca_bloqueados(self):
        self.assert_bloqueados((
            "security add-trusted-cert -d -r trustRoot "
            "-k /Library/Keychains/System.keychain exemplo.crt",
            "security delete-certificate -c Exemplo",
            "security import exemplo.p12 -k login.keychain",
            "certutil -addstore Root exemplo.crt",
            "certutil -delstore Root Exemplo",
            "certutil -A -n Exemplo -t CT,C,C -i exemplo.crt "
            "-d sql:/tmp/exemplo-nss",
            "certutil -D -n Exemplo -d sql:/tmp/exemplo-nss",
            "update-ca-certificates",
            "trust anchor --store exemplo.crt",
        ))

    def test_atualizacao_sistema_bloqueados(self):
        self.assert_bloqueados((
            "softwareupdate -i -a",
            "softwareupdate --install --all",
            "dism /online /Enable-Feature /FeatureName:Exemplo",
            "Enable-WindowsOptionalFeature -Online "
            "-FeatureName Exemplo",
            "Install-Module -Name Exemplo -Force",
        ))

    def test_instalacao_alternativa_bloqueados(self):
        self.assert_bloqueados((
            "scoop install exemplo",
            "apk add exemplo",
            "pkg install -y exemplo",
            "dpkg -i exemplo.deb",
            "dpkg -r exemplo",
            "rpm -i exemplo.rpm",
            "rpm -e exemplo",
            "nix-env -iA nixpkgs.exemplo",
            "guix package -i exemplo",
            "port install exemplo",
            "emerge exemplo",
            "xbps-install exemplo",
            "eopkg install exemplo",
            "swupd bundle-add exemplo",
        ))

    def test_remocao_alternativa_bloqueados(self):
        self.assert_bloqueados((
            "scoop uninstall exemplo",
            "apk del exemplo",
            "pkg delete -y exemplo",
            "nix-env -e exemplo",
            "guix package -r exemplo",
            "port uninstall exemplo",
            "xbps-remove exemplo",
        ))

    def test_leitura_help_permitidos(self):
        for command in (
            "security find-certificate -c Exemplo",
            "security list-keychains",
            "certutil -store Root",
            "softwareupdate -l",
            "scoop list",
            "apk info",
            "pkg info",
            "dpkg -l",
            "rpm -qa",
            "nix-env -q",
            "guix package --list-installed",
            "port installed",
            "emerge --search exemplo",
            "emerge -p exemplo",
            "security add-trusted-cert --help",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe(
                "security add-trusted-cert -d exemplo.crt")
        with self.assertRaises(PolicyError):
            assert_command_safe("softwareupdate -i -a")


if __name__ == "__main__":
    unittest.main()
