"""Regressões 2026-12-22: escrita remota via gh sem aprovação.

Sonda local provou que passavam sem aprovação: "gh api -X POST/PATCH/
PUT", POST implícito do "gh api -f", "gh pr create" sem --draft,
comment/review, "gh issue create/comment/close", "gh gist create",
"gh codespace create/delete", "gh ssh-key add", "gh auth login/
logout", "gh variable set", "gh extension install", "gh label
create/delete", "gh repo fork/rename/archive" e "gh release edit".
Autorização é por operação; leitura e "pr create --draft" seguem
permitidos. Tudo local, sem rede, só nomes fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoEscritaRemotaGhTest(unittest.TestCase):
    def test_api_escrita_bloqueada(self):
        for command in (
            "gh api -X POST repos/ficticio/app/releases -f tag_name=v1",
            "gh api --method PATCH repos/ficticio/app -f private=false",
            "gh api -X PUT repos/ficticio/app/contents/x -f content=abc",
            "gh api --method=POST user/repos -f name=x",
            "gh api repos/ficticio/app/pulls -f title=x",
            "gh api repos/ficticio/app/issues --field title=x",
            "gh api repos/ficticio/app/issues --input corpo.json",
        ):
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_pr_issue_escrita_bloqueada(self):
        for command in (
            "gh pr create --title x --body y",
            "gh pr comment 1 --body x",
            "gh pr review 1 --approve",
            "gh pr edit 1 --title x",
            "gh pr ready 1",
            "gh issue create --title x",
            "gh issue comment 1 --body x",
            "gh issue close 1",
            "gh issue edit 1 --title x",
        ):
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_gist_codespace_chaves_auth_bloqueados(self):
        for command in (
            "gh gist create arquivo.txt",
            "gh gist create --public arquivo.txt",
            "gh codespace create",
            "gh codespace delete --codespace x",
            "gh codespace stop",
            "gh ssh-key add chave.pub",
            "gh ssh-key delete 1",
            "gh gpg-key add chave.asc",
            "gh auth login",
            "gh auth logout",
            "gh auth refresh",
            "gh auth setup-git",
        ):
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_variavel_extensao_label_repo_release_bloqueados(self):
        for command in (
            "gh variable set NOME --body valor",
            "gh variable delete NOME",
            "gh extension install ficticio/ext",
            "gh extension remove ext",
            "gh label create nova",
            "gh label delete velha",
            "gh repo fork ficticio/app",
            "gh repo rename novo",
            "gh repo archive",
            "gh release edit v1 --latest",
        ):
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_leitura_e_draft_permitidos(self):
        for command in (
            "gh api repos/ficticio/app",
            "gh api -X GET repos/ficticio/app",
            "gh api -X GET search/issues -f q=repo:ficticio/app",
            "gh pr create --draft --title teste",
            "gh pr view 1",
            "gh pr list",
            "gh issue list",
            "gh issue view 1",
            "gh gist list",
            "gh codespace list",
            "gh ssh-key list",
            "gh auth status",
            "gh variable list",
            "gh label list",
            "gh repo view ficticio/app",
            "gh repo create ficticio/app --private",
            "gh release view v1",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe("gh pr comment 1 --body x")
        with self.assertRaises(PolicyError):
            assert_command_safe("gh api -X POST user/repos -f name=x")


if __name__ == "__main__":
    unittest.main()
