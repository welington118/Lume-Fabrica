"""Regressões 2026-12-22: destruição local sem aprovação.

Sonda local provou que passavam sem aprovação: "shred"/"wipe"/
"truncate -s 0", "find -exec rm", "xargs rm", "chmod/chown -R",
"git rebase/filter-branch/filter-repo", "git remote remove/set-url",
"git tag -d", "git gc --prune=now", "git reflog expire",
"crontab -r", "systemctl stop/disable", "shutdown"/"reboot" e
"kill -9". Leitura/preparo e recuperação (rebase --abort) seguem
permitidos. Tudo local, sem rede, só nomes fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoDestruicaoLocalTest(unittest.TestCase):
    def test_apagamento_irreversivel_bloqueado(self):
        for command in (
            "shred -u arquivo.txt",
            "sudo shred arquivo.txt",
            "wipe -r pasta",
            "srm arquivo.txt",
            "truncate -s 0 dados.db",
            "truncate --size=0 dados.db",
            "find . -name '*.log' -exec rm {} +",
            "find . -type f -execdir rm {} ;",
            "find . -type f | xargs rm",
            "find . -type f -print0 | xargs -0 rm",
        ):
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_permissao_recursiva_bloqueada(self):
        for command in (
            "chmod -R 777 .",
            "chmod -R 000 src",
            "chmod --recursive 755 pasta",
            "chown -R outro:grupo .",
            "chgrp -R grupo pasta",
        ):
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_reescrita_historico_refs_bloqueada(self):
        for command in (
            "git rebase -i HEAD~5",
            "git rebase origin/dev",
            "git filter-branch --all",
            "git filter-repo --force",
            "git remote remove origin",
            "git remote set-url origin https://exemplo.invalid/x.git",
            "git remote rename origin upstream",
            "git remote prune origin",
            "git tag -d v1",
            "git tag --delete v1",
            "git gc --prune=now --aggressive",
            "git reflog expire --expire=now --all",
            "git reflog delete HEAD@{1}",
            "git -C projeto rebase origin/dev",
        ):
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_sistema_agendamento_bloqueados(self):
        for command in (
            "crontab -r",
            "systemctl stop servico",
            "systemctl --user disable servico",
            "systemctl mask servico",
            "service servico stop",
            "shutdown -h now",
            "sudo reboot",
            "poweroff",
            "kill -9 1234",
            "pkill -9 python3",
            "killall -KILL processo",
            "history -c",
        ):
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_leitura_preparo_recuperacao_permitidos(self):
        for command in (
            "chmod +x tools/script.py",
            "chmod 644 README.md",
            "find . -name '*.py'",
            "find . -type f | xargs grep -l padrao",
            "truncate --help",
            "git tag -l",
            "git remote -v",
            "git reflog",
            "git log --oneline",
            "git rebase --abort",
            "git rebase --continue",
            "crontab -l",
            "systemctl status servico",
            "kill 1234",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe("shred -u arquivo.txt")
        with self.assertRaises(PolicyError):
            assert_command_safe("git rebase origin/dev")
        with self.assertRaises(PolicyError):
            assert_command_safe("systemctl stop servico")


if __name__ == "__main__":
    unittest.main()
