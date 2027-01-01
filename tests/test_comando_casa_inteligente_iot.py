"""Regressões 2026-12-22: casa inteligente/IoT.

Sonda local provou que passavam sem aprovação: mosquitto_pub,
hass-cli service call lock.unlock, chip-tool onoff on/pairing,
kasa on, hueadm lights on, hivemq/mqtt publish,
openhab-cli console e esphome upload — destranca/abre/liga
dispositivo físico, pareia aparelho novo ou grava firmware sem
revisão. Leitura e --help/--version seguem permitidos.
Só nomes/endereços fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoCasaInteligenteIotTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_mqtt_publicacao_bloqueados(self):
        self.assert_bloqueados((
            "mosquitto_pub -h exemplo.local -t casa/fechadura "
            "-m destravar",
            "mosquitto_pub -t casa/portao -m abrir",
            "mosquitto_ctrl dynsec createClient exemplo",
            "hivemq mqtt publish -t casa/porta -m abrir",
            "mqtt publish -t casa/porta -m abrir",
        ))

    def test_home_assistant_openhab_bloqueados(self):
        self.assert_bloqueados((
            "hass-cli service call lock.unlock "
            "--arguments entity_id=lock.exemplo",
            "hass-cli service call cover.open_cover",
            "hass-cli event fire exemplo",
            "hass-cli state edit lock.exemplo",
            "openhab-cli console",
            "openhab-cli restore exemplo.zip",
        ))

    def test_matter_chip_tool_bloqueados(self):
        self.assert_bloqueados((
            "chip-tool onoff on 123 1",
            "chip-tool onoff toggle 123 1",
            "chip-tool doorlock unlock-door 123 1",
            "chip-tool windowcovering up-or-open 123 1",
            "chip-tool pairing code 123 MT:EXEMPLO",
            "chip-tool interactive start",
        ))

    def test_dispositivo_fisico_firmware_bloqueados(self):
        self.assert_bloqueados((
            "kasa --host 192.0.2.10 on",
            "kasa --host 192.0.2.10 off",
            "kasa --host 192.0.2.10 factory-reset",
            "hueadm lights 1 on",
            "hueadm user create",
            "esphome upload exemplo.yaml",
            "esphome run exemplo.yaml",
        ))

    def test_leitura_help_permitidos(self):
        for command in (
            "mosquitto_sub -h exemplo.local -t casa/temperatura",
            "mosquitto_pub --help",
            "mqtt subscribe -t casa/temperatura",
            "hass-cli state get lock.exemplo",
            "hass-cli service list",
            "hass-cli --help",
            "chip-tool onoff read on-off 123 1",
            "chip-tool doorlock read lock-state 123 1",
            "chip-tool --help",
            "kasa --host 192.0.2.10 state",
            "kasa discover",
            "hueadm lights",
            "openhab-cli status",
            "esphome compile exemplo.yaml",
            "esphome logs exemplo.yaml",
            "esphome --help",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe(
                "mosquitto_pub -t casa/fechadura -m destravar")
        with self.assertRaises(PolicyError):
            assert_command_safe(
                "hass-cli service call lock.unlock")


if __name__ == "__main__":
    unittest.main()
