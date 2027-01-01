"""Regressões 2026-12-22: publicação P2P/transmissão/cópia remota.

Sonda local provou que passavam sem aprovação: ipfs add/name
publish/pin add, ffmpeg p/ rtmp://, obs --startstreaming,
transmission-remote -a, aria2c torrent/magnet e rsync/scp/sftp
p/ host remoto — publica arquivo, transmite ao vivo, semeia
torrent ou copia o projeto p/ fora sem revisão. Leitura, cópia
local, dry-run e --help/--version seguem permitidos.
Só nomes/endereços fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoPublicacaoP2pTransmissaoCopiaRemotaTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_ipfs_publicacao_bloqueados(self):
        self.assert_bloqueados((
            "ipfs add arquivo-exemplo.txt",
            "ipfs add -r pasta-exemplo/",
            "ipfs name publish /ipfs/QmExemplo",
            "ipfs pin add QmExemplo",
            "ipfs daemon",
            "ipfs files write /exemplo.txt arquivo.txt",
        ))

    def test_transmissao_ao_vivo_bloqueados(self):
        self.assert_bloqueados((
            "ffmpeg -i video.mp4 -f flv rtmp://exemplo.com/live/chave",
            "ffmpeg -re -i video.mp4 -f mpegts srt://exemplo.com:9000",
            "obs --startstreaming",
            "obs-studio --startrecording",
        ))

    def test_torrent_semeadura_bloqueados(self):
        self.assert_bloqueados((
            "transmission-remote -a arquivo-exemplo.torrent",
            "transmission-remote --add arquivo-exemplo.torrent",
            "transmission-cli arquivo-exemplo.torrent",
            "aria2c arquivo-exemplo.torrent",
            "aria2c magnet:?xt=urn:btih:EXEMPLO",
            "deluge-console add arquivo-exemplo.torrent",
        ))

    def test_copia_remota_bloqueados(self):
        self.assert_bloqueados((
            "rsync -av ./projeto/ usuario@exemplo.com:/srv/projeto/",
            "rsync -av --delete ./projeto/ usuario@exemplo.com:/srv/",
            "rsync -av ./projeto/ rsync://exemplo.com/projeto/",
            "scp arquivo.txt usuario@exemplo.com:/tmp/",
            "scp -r pasta/ usuario@exemplo.com:/srv/pasta/",
            "sftp usuario@exemplo.com",
        ))

    def test_leitura_local_help_permitidos(self):
        for command in (
            "ipfs cat QmExemplo",
            "ipfs ls QmExemplo",
            "ipfs pin ls",
            "ipfs --help",
            "ffmpeg -i entrada.mp4 saida.mp4",
            "ffmpeg -version",
            "obs --help",
            "transmission-remote -l",
            "aria2c https://exemplo.com/arquivo.zip",
            "rsync -a build/ dist/",
            "rsync -av --dry-run ./projeto/ usuario@exemplo.com:/srv/",
            "scp usuario@exemplo.com:/srv/arquivo.txt ./arquivo.txt",
            "sftp --help",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe("ipfs add arquivo-exemplo.txt")
        with self.assertRaises(PolicyError):
            assert_command_safe(
                "rsync -av ./projeto/ usuario@exemplo.com:/srv/projeto/")


if __name__ == "__main__":
    unittest.main()
