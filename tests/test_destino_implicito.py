"""Destino implícito: push sem refspec/HEAD, commit e gh pr merge.

Fecha o ponto cego da defesa textual (destino fora do texto do
comando). Nenhum comando real é executado; só a política é chamada.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

from lume_fabrica.security import (
    PolicyError, assert_implicit_destination_safe as guard)


class DestinoImplicitoTest(unittest.TestCase):
    def test_push_sem_refspec_na_main_bloqueia(self):
        with self.assertRaises(PolicyError):
            guard("git push", current_branch="main")
        with self.assertRaises(PolicyError):
            guard("git push origin", current_branch="refs/heads/PLAY")

    def test_push_sem_refspec_destino_desconhecido_bloqueia(self):
        with self.assertRaises(PolicyError):
            guard("git push origin")
        with self.assertRaises(PolicyError):
            guard("git push", current_branch="  ")

    def test_push_sem_refspec_em_dev_passa(self):
        guard("git push", current_branch="dev/fabrica-x")
        guard("git push origin", current_branch="feature/main")

    def test_push_head_usa_branch_atual(self):
        with self.assertRaises(PolicyError):
            guard("git push origin HEAD", current_branch="master")
        guard("git push origin HEAD", current_branch="dev/x")
        with self.assertRaises(PolicyError):
            guard("git push origin HEAD")  # sem contexto: fail-closed

    def test_push_destino_explicito_dispensa_contexto(self):
        guard("git push origin dev/x")
        guard("git push origin HEAD:dev/x")
        # Destino explícito protegido é do outro guarda; aqui não passa
        # por implícito nem exige contexto.
        guard("git push origin dev/x:main")

    def test_push_all_mirror_tags_bloqueia_sempre(self):
        for cmd in ("git push --all origin", "git push --mirror origin",
                    "git push origin --tags"):
            with self.assertRaises(PolicyError):
                guard(cmd, current_branch="dev/x")

    def test_commit_na_protegida_ou_desconhecida_bloqueia(self):
        with self.assertRaises(PolicyError):
            guard("git commit -m x", current_branch="origin/main")
        with self.assertRaises(PolicyError):
            guard("git commit -m x")
        guard("git commit -m x", current_branch="dev/x")
        guard("git commit --dry-run")  # leitura, sem destino

    def test_gh_pr_merge_exige_base_conhecida_nao_protegida(self):
        with self.assertRaises(PolicyError):
            guard("gh pr merge 2", pr_base="main")
        with self.assertRaises(PolicyError):
            guard("gh pr merge 2")
        guard("gh pr merge 2", pr_base="dev/integracao")

    def test_segmentos_e_opcoes_globais(self):
        with self.assertRaises(PolicyError):
            guard("git status && git push", current_branch="main")
        with self.assertRaises(PolicyError):
            guard("git -C /tmp/x commit -m y", current_branch="PLAY")
        guard("git status; git log --oneline")  # leitura não exige destino

    def test_destino_protegido_bloqueado_sem_valvula(self):
        # Sem válvula geral: destino protegido bloqueia; liberação só
        # via aprovação por operação no chamador.
        with self.assertRaises(PolicyError):
            guard("git push", current_branch="main")
        with self.assertRaises(PolicyError):
            guard("gh pr merge 2", pr_base="main")

    def test_comando_invalido_nao_ecoa_entrada(self):
        with self.assertRaises(PolicyError):
            guard("")
        with self.assertRaises(PolicyError):
            guard(None)


if __name__ == "__main__":
    unittest.main()
