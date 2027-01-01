"""Regressões 2026-12-22: mutação de rede local sem aprovação.

Sonda local provou que passavam sem aprovação: pfctl -d/-e/-f,
netsh advfirewall set/interface ip set, ip route add/del,
ip link set down, ip addr add, route add/delete, ifconfig
down/<ip>, nmcli connection up/down/delete/modify, nmcli
radio/networking off, networksetup -set* e resolvectl dns —
derruba/altera rede, rota, DNS ou firewall local só por trocar
o iptables/ufw/firewall-cmd já bloqueados pela CLI do outro
sistema. Leitura e --help seguem permitidos. Só nomes/IPs
fictícios (192.0.2.0/24, TEST-NET-1), sem rede.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoRedeLocalTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_pfctl_netsh_bloqueados(self):
        self.assert_bloqueados((
            "pfctl -d",
            "pfctl -e",
            "pfctl -f /etc/pf.conf",
            "netsh advfirewall set allprofiles state off",
            "netsh interface ip set address name=exemplo "
            "static 192.0.2.10",
            "netsh interface set interface exemplo disable",
            "netsh wlan disconnect",
        ))

    def test_ip_route_link_addr_bloqueados(self):
        self.assert_bloqueados((
            "ip route add default via 192.0.2.1",
            "ip route del default",
            "ip route replace default via 192.0.2.1",
            "ip link set eth0 down",
            "ip link set eth0 up",
            "ip addr add 192.0.2.10/24 dev eth0",
            "ip addr del 192.0.2.10/24 dev eth0",
            "ip neigh flush all",
            "route add default gw 192.0.2.1",
            "route delete default",
        ))

    def test_ifconfig_nmcli_bloqueados(self):
        self.assert_bloqueados((
            "ifconfig eth0 down",
            "ifconfig eth0 192.0.2.10 netmask 255.255.255.0",
            "nmcli connection up exemplo",
            "nmcli connection down exemplo",
            "nmcli connection delete exemplo",
            "nmcli connection modify exemplo ipv4.dns 192.0.2.53",
            "nmcli device disconnect eth0",
            "nmcli radio wifi off",
            "nmcli networking off",
        ))

    def test_networksetup_resolvectl_bloqueados(self):
        self.assert_bloqueados((
            "networksetup -setairportpower en0 off",
            "networksetup -setdnsservers Wi-Fi 192.0.2.53",
            "resolvectl dns eth0 192.0.2.53",
            "resolvectl revert eth0",
        ))

    def test_leitura_help_permitidos(self):
        for command in (
            "pfctl -s info",
            "pfctl -s rules",
            "netsh advfirewall show allprofiles",
            "netsh interface ip show config",
            "ip route show",
            "ip addr show",
            "ip link show",
            "route -n get default",
            "ifconfig eth0",
            "nmcli connection show",
            "nmcli device status",
            "nmcli radio wifi",
            "networksetup -getairportpower en0",
            "networksetup -listallhardwareports",
            "resolvectl status",
            "ip route add --help",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe("pfctl -d")
        with self.assertRaises(PolicyError):
            assert_command_safe(
                "ip route add default via 192.0.2.1")


if __name__ == "__main__":
    unittest.main()
