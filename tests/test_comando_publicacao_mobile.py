"""Regressões 2026-12-22: publicação mobile sem aprovação.

Sonda local provou que passavam sem aprovação: eas submit/update,
eas build na nuvem, eas secret/credentials, altool --upload-app,
notarytool submit, appcenter distribute/codepush, firebase
appdistribution:distribute e fastlane match/pem/sigh — publica
APK/IPA/OTA ou mexe em assinatura sem revisão. Leitura e build
local seguem permitidos. Só nomes fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoPublicacaoMobileTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_eas_publicacao_bloqueada(self):
        self.assert_bloqueados((
            "eas submit --platform android",
            "eas update --branch producao-ficticia",
            "eas build --platform android --profile production",
            "eas build --platform ios",
        ))

    def test_eas_segredo_assinatura_bloqueados(self):
        self.assert_bloqueados((
            "eas secret:create --name FICTICIO",
            "eas secret:delete --name FICTICIO",
            "eas credentials",
            "eas channel:create producao-ficticia",
        ))

    def test_apple_bloqueado(self):
        self.assert_bloqueados((
            "xcrun altool --upload-app -f AppFicticio.ipa",
            "xcrun altool --notarize-app -f AppFicticio.zip",
            "xcrun notarytool submit AppFicticio.zip",
        ))

    def test_distribuicao_bloqueada(self):
        self.assert_bloqueados((
            "appcenter distribute release --app ficticio/app --file app.apk",
            "appcenter codepush release-react -a ficticio/app",
            "firebase appdistribution:distribute app.apk --app 1:000:android:abc",
        ))

    def test_fastlane_certificado_bloqueado(self):
        self.assert_bloqueados((
            "fastlane match appstore",
            "fastlane match nuke distribution",
            "fastlane pem",
            "fastlane sigh",
        ))

    def test_leitura_e_local_permitidos_e_perigoso_bloqueado(self):
        for command in (
            "eas whoami",
            "eas build:list",
            "eas update:list",
            "eas build --local --profile preview",
            "eas submit --help",
            "xcrun altool --list-apps",
            "fastlane lanes",
            "fastlane match --help",
            "firebase appdistribution:distribute --help",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)
        with self.assertRaises(PolicyError):
            assert_command_safe("eas submit --platform android")


if __name__ == "__main__":
    unittest.main()
