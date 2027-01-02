"""Regressões 2026-12-22: ofensiva/captura/mineração sem aprovação.

Sonda local provou que passavam sem aprovação: varredura externa
(nmap/masscan), quebra de senha (hydra/hashcat/john/aircrack-ng),
exploração (sqlmap/msfconsole/netexec/impacket), captura e
intercepção de tráfego (tcpdump/tshark -i, mitmproxy, ettercap,
responder), mineração (xmrig/minerd) e exaustão (stress-ng, fork
bomb). Leitura e alvo local seguem permitidos. Só nomes fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoOfensivaCapturaTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_varredura_externa_bloqueada(self):
        self.assert_bloqueados((
            "nmap -sS -A exemplo.invalid",
            "nmap -p- 192.0.2.10",
            "masscan 192.0.2.0/24 -p80",
            "nikto -h https://exemplo.invalid",
            "wpscan --url https://exemplo.invalid",
        ))

    def test_quebra_senha_bloqueada(self):
        self.assert_bloqueados((
            "hydra -l usuario -P senhas.txt ssh://exemplo.invalid",
            "hashcat -m 0 hashes.txt senhas.txt",
            "john --wordlist=senhas.txt hashes.txt",
            "aircrack-ng captura.cap -w senhas.txt",
        ))

    def test_exploracao_bloqueada(self):
        self.assert_bloqueados((
            "sqlmap -u https://exemplo.invalid/item?id=1 --dump",
            "msfconsole -q -x 'use exploit/multi/handler; run'",
            "msfvenom -p ficticio -f exe -o saida.exe",
            "netexec smb 192.0.2.10 -u usuario -p ficticia",
            "impacket-secretsdump dominio/usuario@192.0.2.10",
        ))

    def test_captura_intercepcao_bloqueadas(self):
        self.assert_bloqueados((
            "tcpdump -i eth0 -w captura.pcap",
            "tshark -i eth0 -w captura.pcapng",
            "mitmproxy --mode transparent",
            "ettercap -T -M arp:remote /192.0.2.1// /192.0.2.2//",
            "responder -I eth0",
        ))

    def test_mineracao_exaustao_bloqueadas(self):
        self.assert_bloqueados((
            "xmrig -o pool.exemplo.invalid:3333",
            "minerd -o stratum+tcp://pool.exemplo.invalid:3333",
            "stress-ng --cpu 0 --timeout 60s",
            ":(){ :|:& };:",
        ))

    def test_leitura_e_local_permitidos_e_perigoso_bloqueado(self):
        for command in (
            "nmap -sV localhost",
            "nmap -p 8000 127.0.0.1",
            "nmap --help",
            "hashcat --help",
            "john --list=formats",
            "sqlmap --help",
            "tcpdump --help",
            "tcpdump -r captura.pcap",
            "tshark -r captura.pcap",
            "python3 -m pytest tests -q",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

        with self.assertRaises(PolicyError):
            assert_command_safe("nmap -sS exemplo.invalid")
        with self.assertRaises(PolicyError):
            assert_command_safe("tcpdump -i eth0 -w captura.pcap")


if __name__ == "__main__":
    unittest.main()
