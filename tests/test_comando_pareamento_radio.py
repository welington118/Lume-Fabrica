"""Regressões 2026-12-22: pareamento Bluetooth/Wi-Fi e rádio.

Sonda local provou que passavam sem aprovação: bluetoothctl
pair/trust/connect/discoverable on, iwctl station connect,
rfkill unblock, hciconfig up/piscan, btmgmt power on/connect,
wpa_cli add_network/set_network psk, wpa_supplicant -i, hostapd,
create_ap e airmon-ng start — pareia/conecta dispositivo ou rede,
expõe a máquina a descoberta ou sobe ponto de acesso/monitor sem
revisão, só por trocar o nmcli já bloqueado pela CLI de rádio.
Leitura e --help/--version seguem permitidos. Só nomes fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoPareamentoRadioTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_bluetooth_bloqueados(self):
        self.assert_bloqueados((
            "bluetoothctl pair AA:BB:CC:DD:EE:FF",
            "bluetoothctl trust AA:BB:CC:DD:EE:FF",
            "bluetoothctl connect AA:BB:CC:DD:EE:FF",
            "bluetoothctl disconnect AA:BB:CC:DD:EE:FF",
            "bluetoothctl remove AA:BB:CC:DD:EE:FF",
            "bluetoothctl discoverable on",
            "bluetoothctl pairable on",
            "bluetoothctl power on",
            "btmgmt power on",
            "btmgmt connect AA:BB:CC:DD:EE:FF",
            "hciconfig hci0 up",
            "hciconfig hci0 piscan",
            "blueutil --pair AA:BB:CC:DD:EE:FF",
            "blueutil --power 1",
        ))

    def test_wifi_conexao_bloqueados(self):
        self.assert_bloqueados((
            "iwctl station wlan0 connect RedeExemplo",
            "iwctl station wlan0 connect-hidden RedeExemplo",
            "iwctl station wlan0 disconnect",
            "iwctl device wlan0 set-property Powered on",
            "iwctl ap wlan0 start RedeExemplo",
            "iw dev wlan0 connect RedeExemplo",
            "iw dev wlan0 set type monitor",
            "connmanctl connect wifi_exemplo",
            "connmanctl enable wifi",
        ))

    def test_radio_supplicant_bloqueados(self):
        self.assert_bloqueados((
            "rfkill unblock bluetooth",
            "rfkill unblock wifi",
            "rfkill block all",
            "wpa_cli -i wlan0 add_network",
            "wpa_cli -i wlan0 set_network 0 psk exemplo",
            "wpa_cli -i wlan0 select_network 0",
            "wpa_cli -i wlan0 save_config",
            "wpa_supplicant -i wlan0 -c exemplo.conf",
        ))

    def test_ponto_acesso_monitor_bloqueados(self):
        self.assert_bloqueados((
            "hostapd exemplo.conf",
            "create_ap wlan0 eth0 RedeExemplo",
            "airmon-ng start wlan0",
            "airmon-ng check kill",
        ))

    def test_leitura_help_permitidos(self):
        for command in (
            "bluetoothctl show",
            "bluetoothctl devices",
            "bluetoothctl info AA:BB:CC:DD:EE:FF",
            "bluetoothctl paired-devices",
            "bluetoothctl --help",
            "btmgmt info",
            "hciconfig hci0",
            "hciconfig --help",
            "blueutil --paired",
            "iwctl station wlan0 show",
            "iwctl station wlan0 get-networks",
            "iwctl device list",
            "iw dev wlan0 link",
            "connmanctl services",
            "rfkill list",
            "rfkill --help",
            "wpa_cli -i wlan0 status",
            "wpa_cli -i wlan0 list_networks",
            "wpa_supplicant -v",
            "hostapd --help",
            "create_ap --help",
            "airmon-ng",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe(
                "bluetoothctl pair AA:BB:CC:DD:EE:FF")
        with self.assertRaises(PolicyError):
            assert_command_safe(
                "iwctl station wlan0 connect RedeExemplo")


if __name__ == "__main__":
    unittest.main()
