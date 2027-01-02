"""Regressões 2026-12-22: VPN/rede privada e acesso remoto.

Sonda local provou que passavam sem aprovação: wg-quick up,
wg set peer, openvpn --config, zerotier-cli join, tailscale
up --ssh/down, netbird up, nordvpn/mullvad/protonvpn/
expressvpn connect, x11vnc/wayvnc/vncserver, rustdesk
--service, anydesk --start-service e sunshine/xrdp/krfb/
vino-server/parsecd — entra em rede privada, muda rota/DNS
ou expõe a tela/teclado da máquina só por trocar o ngrok/
ssh -R já bloqueados pela CLI de VPN/acesso remoto. Leitura
e --help seguem permitidos. Só nomes fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoVpnAcessoRemotoTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_wireguard_openvpn_bloqueados(self):
        self.assert_bloqueados((
            "wg-quick up exemplo",
            "wg-quick down exemplo",
            "wg set exemplo peer chave-exemplo allowed-ips 0.0.0.0/0",
            "openvpn --config exemplo.ovpn",
            "openvpn --daemon --config exemplo.ovpn",
        ))

    def test_rede_privada_bloqueados(self):
        self.assert_bloqueados((
            "zerotier-cli join 0123456789abcdef",
            "zerotier-cli leave 0123456789abcdef",
            "tailscale up --ssh",
            "tailscale down",
            "tailscale logout",
            "netbird up",
            "netbird down",
        ))

    def test_vpn_comercial_bloqueados(self):
        self.assert_bloqueados((
            "nordvpn connect",
            "mullvad connect",
            "protonvpn connect",
            "expressvpn connect",
            "nordvpn disconnect",
        ))

    def test_servidor_acesso_remoto_bloqueados(self):
        self.assert_bloqueados((
            "x11vnc -display :0",
            "wayvnc 0.0.0.0",
            "vncserver :1",
            "tigervncserver :1",
            "rustdesk --service",
            "anydesk --start-service",
            "sunshine",
            "xrdp",
            "krfb",
            "vino-server",
            "parsecd",
        ))

    def test_leitura_help_permitidos(self):
        for command in (
            "wg show",
            "wg show exemplo",
            "tailscale status",
            "zerotier-cli listnetworks",
            "nordvpn status",
            "mullvad status",
            "openvpn --version",
            "x11vnc --help",
            "rustdesk --help",
            "wg-quick up --help",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe("wg-quick up exemplo")
        with self.assertRaises(PolicyError):
            assert_command_safe("x11vnc -display :0")


if __name__ == "__main__":
    unittest.main()
