"""Regressões 2026-12-22: persistência/credencial sem aprovação.

Sonda local provou que passavam sem aprovação: "ssh-copy-id", escrita
em "~/.ssh/authorized_keys", "git config --global
credential.helper/core.hooksPath", "crontab -"/arquivo (instala
agendamento), "systemctl enable/start", escrita em
"~/.bashrc"/"~/.zshrc", "docker login", "aws configure set",
"npm config set ..._authToken", "gcloud config set", "at" e
"loginctl enable-linger". Leitura segue permitida. Tudo local, sem
rede, só nomes/valores fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoPersistenciaCredencialTest(unittest.TestCase):
    def test_acesso_ssh_bloqueado(self):
        for command in (
            "ssh-copy-id user@host-exemplo",
            "echo 'ssh-ed25519 AAAA ficticio' >> ~/.ssh/authorized_keys",
            "tee -a ~/.ssh/authorized_keys < chave.pub",
        ):
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_git_config_global_e_sensivel_bloqueado(self):
        for command in (
            "git config --global credential.helper store",
            "git config --global core.hooksPath /tmp/hooks",
            "git config --system user.email a@b.exemplo",
            "git config credential.helper store",
            "git config core.sshCommand 'ssh -i /tmp/chave'",
            "git credential approve",
        ):
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_agendamento_e_servico_bloqueado(self):
        for command in (
            "echo '0 3 * * * /tmp/x.sh' | crontab -",
            "crontab arquivo.cron",
            "crontab -e",
            "systemctl enable servico-exemplo",
            "systemctl --user start servico-exemplo",
            "systemctl restart servico-exemplo",
            "at now + 1 hour -f /tmp/x.sh",
            "loginctl enable-linger user",
        ):
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_perfil_shell_e_login_bloqueado(self):
        for command in (
            "echo 'export X=1' >> ~/.bashrc",
            "echo 'alias x=y' >> ~/.zshrc",
            "tee -a ~/.profile < trecho.sh",
            "docker login registry.exemplo",
            "aws configure set aws_access_key_id FICTICIO",
            "npm config set //registry.exemplo/:_authToken FICTICIO",
            "gcloud config set account a@b.exemplo",
        ):
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_leitura_e_preparo_permitidos(self):
        for command in (
            "git config --get user.name",
            "git config --global --list",
            "git config user.name 'Nome Exemplo'",
            "crontab -l",
            "systemctl status servico-exemplo",
            "systemctl is-enabled servico-exemplo",
            "cat ~/.bashrc",
            "docker login --help",
            "aws configure list",
            "npm config get registry",
            "gcloud config list",
            "ssh user@host-exemplo",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe("systemctl enable servico-exemplo")
        with self.assertRaises(PolicyError):
            assert_command_safe("crontab arquivo.cron")


if __name__ == "__main__":
    unittest.main()
