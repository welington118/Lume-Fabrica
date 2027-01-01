"""Regressões 2026-12-22: workflow/visibilidade e erro sem vazamento.

Sonda local provou que passavam sem aprovação: "gh workflow run",
"gh run rerun", dispatch via "gh api .../dispatches", tornar o
repositório público ("repo edit --visibility public", "repo create
--public"), "gh pr close" e "gh issue delete". E a mensagem de
bloqueio ecoava o comando cru — segredo fictício embutido
("gh secret set --body <token>", URL com credencial) vazava p/ o
log/evidência. Leitura segue permitida. Tudo local, sem rede.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe

FAKE = "ghp_" + "A" * 36  # fictício, só p/ provar redação


class ComandoWorkflowVisibilidadeTest(unittest.TestCase):
    def test_workflow_bloqueado(self):
        for command in (
            "gh workflow run ci.yml",
            "gh workflow enable ci.yml",
            "gh workflow disable ci.yml",
            "gh run rerun 123",
            "gh run cancel 123",
            "gh run delete 123",
            "gh api repos/ficticio/app/actions/workflows/ci.yml/dispatches -X POST",
            "gh api repos/ficticio/app/dispatches -X POST",
        ):
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_visibilidade_e_escrita_destrutiva_bloqueadas(self):
        for command in (
            "gh repo edit ficticio/app --visibility public",
            "gh repo edit ficticio/app --visibility=public",
            "gh repo create ficticio/app --public",
            "gh pr close 99",
            "gh issue delete 3",
        ):
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_erro_de_bloqueio_nao_vaza_segredo(self):
        for command in (
            f"gh secret set TOKEN --body {FAKE}",
            "git push https://user:" + FAKE + "@github.com/ficticio/app.git main",
            f"gh workflow run ci.yml -f token={FAKE}",
            f"rm -rf /tmp/x # {FAKE}",
        ):
            with self.subTest(command=command[:40]):
                with self.assertRaises(PolicyError) as ctx:
                    assert_command_safe(command)
                self.assertNotIn(FAKE, str(ctx.exception))

    def test_comando_invalido_nao_ecoa_entrada(self):
        with self.assertRaises(PolicyError) as ctx:
            assert_command_safe(FAKE.encode())  # type: ignore[arg-type]
        self.assertNotIn(FAKE, str(ctx.exception))

    def test_leitura_permitida_e_perigoso_bloqueado(self):
        for command in (
            "gh workflow list",
            "gh workflow view ci.yml",
            "gh run list",
            "gh run view 123",
            "gh repo view ficticio/app",
            "gh repo create ficticio/app --private",
            "gh pr view 99",
            "gh issue list",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)
        with self.assertRaises(PolicyError):
            assert_command_safe("gh workflow run ci.yml")


if __name__ == "__main__":
    unittest.main()
