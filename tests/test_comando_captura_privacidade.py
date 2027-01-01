"""Regressões 2026-12-22: captura de tela/clipboard/áudio/câmera.

Sonda local provou que passavam sem aprovação: xclip -o,
xsel --output, wl-paste, pbpaste, Get-Clipboard (lê o
clipboard, onde costuma estar senha copiada), screencapture,
scrot, grim, gnome-screenshot, spectacle, flameshot,
import -window root, maim (fotografa a tela), arecord,
pw-record, parecord, sox -d, rec (grava o microfone),
ffmpeg -f x11grab/avfoundation/alsa (grava tela/câmera/
áudio), v4l2-ctl --stream-to, libcamera-still e fswebcam
(câmera) — captura conteúdo privado do usuário sem revisão.
Escrita no clipboard (xclip -i, wl-copy, pbcopy) também
exige aprovação. Transcode comum, listagem e --help seguem
permitidos. Só nomes fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoCapturaPrivacidadeTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_clipboard_bloqueados(self):
        self.assert_bloqueados((
            "xclip -selection clipboard -o",
            "xsel --clipboard --output",
            "wl-paste",
            "pbpaste",
            "Get-Clipboard",
            "xclip -i exemplo.txt",
            "wl-copy < exemplo.txt",
            "pbcopy < exemplo.txt",
        ))

    def test_captura_tela_bloqueados(self):
        self.assert_bloqueados((
            "screencapture exemplo.png",
            "scrot exemplo.png",
            "grim exemplo.png",
            "gnome-screenshot -f exemplo.png",
            "spectacle -b -o exemplo.png",
            "flameshot gui",
            "import -window root exemplo.png",
            "maim exemplo.png",
        ))

    def test_audio_microfone_bloqueados(self):
        self.assert_bloqueados((
            "arecord exemplo.wav",
            "pw-record exemplo.wav",
            "parecord exemplo.wav",
            "sox -d exemplo.wav",
            "rec exemplo.wav",
        ))

    def test_camera_ffmpeg_bloqueados(self):
        self.assert_bloqueados((
            "ffmpeg -f x11grab -i :0 exemplo.mp4",
            "ffmpeg -f avfoundation -i 0 exemplo.mov",
            "ffmpeg -f alsa -i default exemplo.wav",
            "v4l2-ctl --stream-mmap --stream-to=exemplo.raw",
            "libcamera-still -o exemplo.jpg",
            "fswebcam exemplo.jpg",
        ))

    def test_leitura_help_permitidos(self):
        for command in (
            "ffmpeg -i entrada.mp4 saida.mp4",
            "ffmpeg -version",
            "v4l2-ctl --list-devices",
            "xclip --help",
            "scrot --help",
            "grim --help",
            "arecord --help",
            "import -version",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe("scrot exemplo.png")
        with self.assertRaises(PolicyError):
            assert_command_safe("wl-paste")


if __name__ == "__main__":
    unittest.main()
