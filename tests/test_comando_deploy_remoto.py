"""Regressões 2026-12-22: deploy/execução remota sem aprovação.

Sonda local provou que passavam sem aprovação: fab/cap/mina/kamal
deploy, kamal app exec, sshpass ... ssh host <cmd>, mosh host --
<cmd> e kubectl run (cria pod) — aplica/executa em host ou cluster
real só por trocar a CLI do ansible/ssh já bloqueados.
Listagem/leitura seguem permitidas. Só nomes fictícios, sem rede.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoDeployRemotoTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_fab_cap_mina_bloqueados(self):
        self.assert_bloqueados((
            "fab deploy",
            "fab -H host-exemplo deploy",
            "cap production deploy",
            "cap staging deploy:restart",
            "mina deploy",
            "mina setup",
        ))

    def test_kamal_bloqueado(self):
        self.assert_bloqueados((
            "kamal deploy",
            "kamal setup",
            "kamal rollback",
            "kamal app exec 'ls /app'",
            "kamal app stop",
            "kamal server bootstrap",
        ))

    def test_sshpass_mosh_comando_bloqueados(self):
        self.assert_bloqueados((
            "sshpass -p ficticia ssh user@host-exemplo 'reboot'",
            "sshpass -f arquivo ssh -p 22 user@host-exemplo uptime",
            "mosh user@host-exemplo -- reboot",
            "mosh host-exemplo -- systemctl restart app",
        ))

    def test_kubectl_run_bloqueado(self):
        self.assert_bloqueados((
            "kubectl run tmp --image=alpine -- sh",
            "kubectl -n prod run debug --image=busybox",
        ))

    def test_leitura_listagem_permitidas(self):
        for command in (
            "fab --list",
            "fab -l",
            "fab deploy --help",
            "cap -T",
            "cap --tasks",
            "mina tasks",
            "kamal version",
            "kamal --help",
            "kamal app logs",
            "mosh user@host-exemplo",
            "kubectl get pods",
            "kubectl run tmp --image=alpine --dry-run=client -o yaml",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe("kamal deploy")
        with self.assertRaises(PolicyError):
            assert_command_safe("fab deploy")


if __name__ == "__main__":
    unittest.main()
