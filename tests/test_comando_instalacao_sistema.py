"""Regressões 2026-12-22: instalação global/sistema sem aprovação.

Sonda local provou que passavam sem aprovação: "sudo apt-get install",
"brew/cargo/go/gem install", "npm install -g", "pip install
--user/<url>", "docker run --privileged", "docker system prune
--volumes", "docker compose down -v" e "make install". Dependência
local do projeto e leitura seguem permitidas. Tudo local, sem rede,
só nomes fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoInstalacaoSistemaTest(unittest.TestCase):
    def test_elevacao_e_pacote_sistema_bloqueados(self):
        for command in (
            "sudo apt-get install -y ferramenta",
            "sudo ls /root",
            "doas apk add ferramenta",
            "apt install ferramenta",
            "dnf remove ferramenta",
            "pacman -S ferramenta",
            "brew install ferramenta",
            "brew uninstall ferramenta",
            "snap install ferramenta",
            "flatpak install exemplo.invalid/app",
            "winget install ferramenta",
        ):
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_instalacao_global_linguagem_bloqueada(self):
        for command in (
            "pip install --user pacote",
            "pip3 install --break-system-packages pacote",
            "pip install https://exemplo.invalid/pacote.whl",
            "pip install git+https://exemplo.invalid/repo.git",
            "npm install -g ferramenta",
            "pnpm add --global ferramenta",
            "yarn global add ferramenta",
            "cargo install ferramenta",
            "go install exemplo.invalid/ferramenta@latest",
            "gem install ferramenta",
            "make install",
        ):
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_conteiner_privilegiado_e_prune_bloqueados(self):
        for command in (
            "docker run --privileged imagem",
            "docker run -v /:/host imagem",
            "docker run --network host imagem",
            "docker run --cap-add ALL imagem",
            "docker system prune -a --volumes",
            "docker volume rm dados",
            "docker compose down -v",
            "podman system prune -a",
            "podman volume prune",
        ):
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_dependencia_local_e_leitura_permitidas(self):
        for command in (
            "pip install -r requirements.txt",
            "pip install pacote",
            "npm install",
            "npm ci",
            "pip list",
            "npm list -g",
            "apt list --installed",
            "brew list",
            "docker ps",
            "docker compose ps",
            "docker compose down",
            "docker build .",
            "docker run -v ./dados:/dados imagem",
            "cargo build",
            "go build ./...",
            "make test",
            "echo sudo apt install",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe("sudo apt-get install -y ferramenta")
        with self.assertRaises(PolicyError):
            assert_command_safe("docker run --privileged imagem")


if __name__ == "__main__":
    unittest.main()
