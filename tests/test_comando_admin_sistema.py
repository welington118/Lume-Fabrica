"""Regressões 2026-12-22: administração do sistema/privilégio.

Sonda local provou que passavam sem aprovação (sem sudo, pois o
agente pode já rodar como root): "useradd/usermod -aG sudo/
userdel/passwd/visudo", "iptables -F/-A", "ufw disable/allow",
"nft flush", "firewall-cmd --add-port", "mount/umount/modprobe/
insmod/sysctl -w", "setcap/chmod u+s/chmod 4755/chattr +i" e
"fdisk/parted mklabel/wipefs". Leitura segue permitida. Tudo
local, sem rede, só nomes fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoAdminSistemaTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_contas_bloqueadas(self):
        self.assert_bloqueados((
            "useradd -m novo",
            "usermod -aG sudo novo",
            "userdel -r novo",
            "groupadd devs",
            "visudo",
            "passwd novo",
            "passwd",
        ))

    def test_firewall_bloqueado(self):
        self.assert_bloqueados((
            "iptables -F",
            "iptables -A INPUT -j ACCEPT",
            "ip6tables -P INPUT DROP",
            "nft flush ruleset",
            "nft add rule inet filter input tcp dport 22 accept",
            "ufw disable",
            "ufw allow 22",
            "firewall-cmd --permanent --add-port=22/tcp",
            "firewall-cmd --reload",
        ))

    def test_kernel_bloqueado(self):
        self.assert_bloqueados((
            "mount /dev/sda1 /mnt",
            "umount /mnt",
            "modprobe fuse",
            "insmod modulo.ko",
            "rmmod fuse",
            "sysctl -w net.ipv4.ip_forward=1",
            "sysctl net.ipv4.ip_forward=1",
        ))

    def test_privilegio_bloqueado(self):
        self.assert_bloqueados((
            "setcap cap_net_raw+ep ./app",
            "chmod u+s ./app",
            "chmod g+s pasta",
            "chmod 4755 ./app",
            "chmod 2755 ./app",
            "chattr +i arquivo",
        ))

    def test_disco_bloqueado(self):
        self.assert_bloqueados((
            "fdisk /dev/sda",
            "sfdisk /dev/sda",
            "parted /dev/sda mklabel gpt",
            "parted /dev/sda rm 1",
            "wipefs -a /dev/sda",
            "blkdiscard /dev/sda",
        ))

    def test_leitura_permitida(self):
        for command in (
            "id",
            "groups",
            "iptables -L",
            "iptables -S",
            "ufw status",
            "nft list ruleset",
            "firewall-cmd --list-all",
            "firewall-cmd --state",
            "mount",
            "mount | grep ext4",
            "lsmod",
            "sysctl net.ipv4.ip_forward",
            "sysctl -a",
            "getcap ./app",
            "fdisk -l /dev/sda",
            "parted /dev/sda print",
            "chmod +x tools/script.py",
            "chmod 644 README.md",
            "chmod 755 pasta",
            "lsattr arquivo",
            "passwd --status novo",
            "cat /etc/passwd",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)


if __name__ == "__main__":
    unittest.main()
