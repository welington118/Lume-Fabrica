"""Regressões 2026-12-22: equivalentes de force/delete no git push.

Sonda local provou que passavam sem aprovação: refspec "+main" (force),
"--mirror", destino protegido "HEAD:main"/"main", ":main" (apaga branch
remota), "--delete", opções globais "git -C repo push --force",
"find . -delete" e "git update-ref -d refs/heads/main". Push comum p/
branch isolada continua permitido. Tudo local, sem rede.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class PushEquivalentesTest(unittest.TestCase):
    def test_force_delete_e_destino_protegido_bloqueados(self):
        for command in (
            "git push origin +main",
            "git push origin +feature:feature",
            "git push --mirror origin",
            "git push origin HEAD:main",
            "git push origin main",
            "git push origin HEAD:refs/heads/PLAY",
            "git push origin :main",
            "git push origin :feature",
            "git push --delete origin feature",
            "git push -d origin feature",
            "git -C repo push --force origin feature",
            "git -c user.name=x clean -fd",
            "git --git-dir=.git push -f origin feature",
            "find . -delete",
            "git update-ref -d refs/heads/main",
        ):
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_comandos_comuns_permitidos(self):
        for command in (
            "git push origin lume-fabrica/x",
            "git push origin feature/main",
            "git push origin main:feature",
            "git status",
            "find . -name '*.kt'",
            "git branch -d feature",
            "echo main",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe("git push origin +main")


if __name__ == "__main__":
    unittest.main()
