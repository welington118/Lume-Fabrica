"""Regressões 2026-12-22: telefonia/SMS por modem e SIP.

Sonda local provou que passavam sem aprovação: linphone/
baresip/twinkle discando SIP, asterisk/fs_cli originando
chamada, gammu sendsms e mmcli criando SMS/chamada — liga
p/ terceiro, envia SMS (pode custar) ou mexe no PBX sem
revisão. Leitura (gammu identify, mmcli -L, core show
channels) e --help seguem permitidos.
Só nomes/números fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoTelefoniaSmsTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def assert_permitidos(self, commands):
        for command in commands:
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_sip_bloqueados(self):
        self.assert_bloqueados((
            "linphone -c sip:exemplo@example.invalid",
            "baresip -e 'dial sip:exemplo@example.invalid'",
            "twinkle --call sip:exemplo@example.invalid",
            "sipsak -s sip:exemplo@example.invalid",
        ))

    def test_pbx_bloqueados(self):
        self.assert_bloqueados((
            "asterisk -rx 'channel originate SIP/exemplo "
            "extension 1000@default'",
            "asterisk -rx 'core stop now'",
            "fs_cli -x 'originate user/exemplo &echo'",
            "kamcmd dispatcher.addgw 1 sip:192.0.2.10 0",
        ))

    def test_sms_modem_bloqueados(self):
        self.assert_bloqueados((
            "gammu sendsms TEXT 0000000000 -text 'ola'",
            "gammu sendsms EMS 0000000000 -text 'ola'",
            "gammu dialvoice 0000000000",
            "gammu deleteallsms 1",
        ))

    def test_modemmanager_bloqueados(self):
        self.assert_bloqueados((
            "mmcli -m 0 --messaging-create-sms="
            "\"text='ola',number='0000000000'\"",
            "mmcli -s 0 --send",
            "mmcli -m 0 --voice-create-call="
            "\"number='0000000000'\"",
            "mmcli -m 0 --3gpp-send-ussd='*000#'",
        ))

    def test_simulador_bloqueado(self):
        self.assert_bloqueados((
            "ofono-phonesim -p 12345",
        ))

    def test_leitura_permitidos(self):
        self.assert_permitidos((
            "gammu identify",
            "gammu getallsms",
            "mmcli -L",
            "mmcli -m 0",
            "asterisk -rx 'core show channels'",
            "linphone --help",
            "baresip --help",
            "gammu --help",
            "mmcli --help",
        ))


if __name__ == "__main__":
    unittest.main()
