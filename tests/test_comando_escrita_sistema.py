"""Regressões 2026-12-22: escrita fora do projeto sem aprovação.

Sonda local provou que passavam sem aprovação: redirecionamento e
"tee" p/ /etc, "cp/mv/install/ln" com destino em /usr|/opt,
"mkdir/touch/chmod" em caminho de sistema, "sed -i" em /etc,
extração "tar -C /"/"unzip -d /etc", "rsync --delete" e escrita em
"~/.config/autostart/" (persistência). Leitura de sistema e escrita
local do projeto seguem permitidas. Tudo local, só nomes fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoEscritaSistemaTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_redirecionamento_e_tee_sistema_bloqueados(self):
        self.assert_bloqueados((
            "echo x > /etc/cron.d/job",
            "echo x >> /etc/hosts",
            "echo x | tee /etc/systemd/system/app.service",
            "echo x > ~/.config/autostart/app.desktop",
            "echo x > $HOME/.config/systemd/user/app.service",
        ))

    def test_copia_destino_sistema_bloqueada(self):
        self.assert_bloqueados((
            "cp arquivo.conf /etc/app.conf",
            "mv script.sh /usr/local/bin/script",
            "install -m 755 script.sh /usr/bin/script",
            "ln -sf /tmp/x /usr/local/bin/x",
            "cp -r build /opt/app",
            "cp app.desktop ~/.config/autostart/",
        ))

    def test_criar_alterar_sistema_bloqueado(self):
        self.assert_bloqueados((
            "mkdir -p /etc/app",
            "touch /boot/config.txt",
            "chmod 777 /etc/passwd",
            "chown usuario /var/www/html",
            "sed -i 's/a/b/' /etc/hosts",
            "dd if=imagem.img of=/etc/destino.img",
        ))

    def test_extracao_e_rsync_delete_bloqueados(self):
        self.assert_bloqueados((
            "tar -xzf pacote.tar.gz -C /",
            "tar -xzf pacote.tar.gz -C /etc",
            "unzip -o pacote.zip -d /etc",
            "7z x pacote.7z -o/usr/local",
            "rsync -a --delete build/ /var/www/html/",
            "rsync -a --delete build/ dist/",
        ))

    def test_leitura_e_escrita_local_permitidas(self):
        for command in (
            "cat /etc/hosts",
            "ls /usr/local/bin",
            "cp /etc/hosts copia.txt",
            "cp build/app.apk dist/",
            "mv rascunho.md docs/",
            "mkdir -p build/output",
            "touch build/marcador",
            "chmod +x script.sh",
            "sed -i 's/a/b/' docs/nota.md",
            "echo x > docs/nota.md",
            "echo x > /tmp/saida.txt",
            "tar -xzf pacote.tar.gz -C build/",
            "unzip -o pacote.zip -d build/",
            "ln -sf ../shared arquivo-link",
            "rsync -a build/ dist/",
            "grep -i nome /etc/hosts",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe("cp arquivo.conf /etc/app.conf")
        with self.assertRaises(PolicyError):
            assert_command_safe("echo x > /etc/hosts")


if __name__ == "__main__":
    unittest.main()
