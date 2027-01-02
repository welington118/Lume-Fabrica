"""Regressões 2026-12-22: assinatura de artefato sem aprovação.

Sonda local provou que passavam sem aprovação: cosign
sign/attest/copy/attach, notation sign, minisign -S/-G,
signify -S/-G, gpg --detach-sign/--clearsign/-s/-b/
--send-keys/--sign-key/--edit-key/--import/--recv-keys,
codesign --sign, osslsigncode/signtool sign, rekor-cli
upload e sq sign/key generate — assina artefato como
confiável, publica assinatura/chave em registro ou
keyserver, gera chave de assinatura ou importa confiança
só por trocar o apksigner/jarsigner já bloqueados pela
ferramenta de assinatura genérica. Leitura (cosign
verify/tree, minisign/signify -V, signify -C, gpg
--verify/--list-keys, codesign --verify/-dv, osslsigncode/
signtool/notation/sq verify, rekor-cli search) e --help
seguem permitidos. Só nomes/endereços fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoAssinaturaArtefatoTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def assert_permitidos(self, commands):
        for command in commands:
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_cosign_notation_bloqueados(self):
        self.assert_bloqueados((
            "cosign sign registro.exemplo.invalid/app:latest",
            "cosign sign-blob --key chave-ficticia.key app.apk",
            "cosign attest --predicate evidencia.json "
            "registro.exemplo.invalid/app:latest",
            "cosign copy registro.exemplo.invalid/app:latest "
            "outro.exemplo.invalid/app:latest",
            "cosign attach signature --signature assinatura.sig "
            "registro.exemplo.invalid/app:latest",
            "cosign generate-key-pair",
            "notation sign registro.exemplo.invalid/app:latest",
            "notation key generate --default ficticio",
        ))

    def test_minisign_signify_bloqueados(self):
        self.assert_bloqueados((
            "minisign -S -s chave-ficticia.key -m app.apk",
            "minisign -G -p minisign.pub -s minisign.key",
            "minisign -C -s chave-ficticia.key",
            "signify -S -s chave-ficticia.sec -m app.apk",
            "signify -G -p chave.pub -s chave.sec",
        ))

    def test_gpg_bloqueados(self):
        self.assert_bloqueados((
            "gpg --detach-sign --armor app.apk",
            "gpg --clearsign documento.txt",
            "gpg -s documento.txt",
            "gpg -b documento.txt",
            "gpg --send-keys ABCD1234ABCD1234",
            "gpg --sign-key ABCD1234ABCD1234",
            "gpg --edit-key ABCD1234ABCD1234",
            "gpg --import chave-publica.asc",
            "gpg --recv-keys ABCD1234ABCD1234",
        ))

    def test_codesign_outros_bloqueados(self):
        self.assert_bloqueados((
            "codesign --sign 'Identidade Ficticia' app.app",
            "codesign --force --deep --sign - app.app",
            "codesign -s 'Identidade Ficticia' app.app",
            "codesign --remove-signature app.app",
            "osslsigncode sign -certs certificado.pem "
            "-key chave.pem -in app.exe -out app-assinado.exe",
            "signtool sign /f certificado.pfx app.exe",
            "rekor-cli upload --artifact app.apk",
            "sq sign --signer-key chave-ficticia app.apk",
            "sq key generate --own-key",
        ))

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe(
                "cosign sign registro.exemplo.invalid/app:latest")
        with self.assertRaises(PolicyError):
            assert_command_safe("gpg --detach-sign app.apk")

    def test_leitura_permitidos(self):
        self.assert_permitidos((
            "cosign verify registro.exemplo.invalid/app:latest",
            "cosign verify-blob --signature app.sig app.apk",
            "cosign tree registro.exemplo.invalid/app:latest",
            "cosign sign --help",
            "notation verify registro.exemplo.invalid/app:latest",
            "notation list",
            "minisign -V -p minisign.pub -m app.apk",
            "minisign --help",
            "signify -V -p chave.pub -m app.apk",
            "signify -C -p chave.pub -x SHA256.sig",
            "gpg --verify app.apk.asc app.apk",
            "gpg --list-keys",
            "gpg --help",
            "codesign --verify --deep app.app",
            "codesign -dv app.app",
            "osslsigncode verify -in app.exe",
            "signtool verify /pa app.exe",
            "rekor-cli search --artifact app.apk",
            "sq verify --signer-cert certificado.pgp app.apk.sig",
        ))


if __name__ == "__main__":
    unittest.main()
