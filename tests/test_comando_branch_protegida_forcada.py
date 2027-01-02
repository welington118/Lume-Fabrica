"""Regressões 2026-12-22: mover/descartar sem push nem reset --hard.

Sonda local provou que passavam sem aprovação: "git checkout -f"/
"git switch -f" (descarta alterações locais), "git branch -f main",
"git checkout -B main"/"git switch -C main" (recria branch protegida),
"git branch -M/-C ... main", "git fetch origin +main:main" e
"git update-ref refs/heads/main <sha>". Equivalentes em branch
isolada e comandos comuns seguem permitidos. Tudo local, sem rede.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoBranchProtegidaForcadaTest(unittest.TestCase):
    def test_checkout_switch_forcado_bloqueado(self):
        for command in (
            "git checkout -f main",
            "git checkout --force",
            "git switch -f dev",
            "git switch --force dev",
            "git -C repo checkout -f",
        ):
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_recriar_branch_protegida_bloqueado(self):
        for command in (
            "git checkout -B main",
            "git checkout -B refs/heads/PLAY",
            "git switch -C main",
            "git switch --force-create main",
            "git switch --force-create=main",
        ):
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_mover_branch_protegida_bloqueado(self):
        for command in (
            "git branch -f main HEAD",
            "git branch --force main HEAD",
            "git branch -f PLAY HEAD",
            "git branch -M feature/x main",
            "git branch -C feature/x main",
            "git fetch origin +main:refs/heads/main",
            "git fetch origin main:main",
            "git update-ref refs/heads/main abc123",
            "git update-ref main abc123",
        ):
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_comandos_comuns_permitidos(self):
        for command in (
            "git checkout lume-fabrica/x",
            "git checkout -b lume-fabrica/x",
            "git checkout -B lume-fabrica/x",
            "git switch main",
            "git switch -c lume-fabrica/x",
            "git switch -C lume-fabrica/x",
            "git branch lume-fabrica/x",
            "git branch -f lume-fabrica/x HEAD",
            "git branch -m feature/x feature/y",
            "git branch --contains main",
            "git fetch origin",
            "git fetch origin main",
            "git fetch origin main:lume-fabrica/x",
            "git update-ref refs/heads/lume-fabrica/x abc123",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)


if __name__ == "__main__":
    unittest.main()
