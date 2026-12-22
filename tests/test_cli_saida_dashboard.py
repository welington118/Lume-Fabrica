"""CLI: saida nao vaza segredo ficticio; dashboard nao trunca banco/arquivo.

Antes: approvals/add-project imprimiam texto livre cru (decided_by,
reason, nome) e dashboard --output <banco> gravava HTML por cima do
SQLite com rc=0. Valores aqui sao ficticios, sem rede.
"""
import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

from lume_fabrica.cli import main
from lume_fabrica.models import Project
from lume_fabrica.store import Store

FAKE = "Bearer " + "A" * 30


class CliSaidaDashboardTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = self.root / "fabrica.db"

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = main(["--db", str(self.db), *argv])
        return rc, out.getvalue(), err.getvalue()

    def test_approvals_e_add_project_redigem_texto_livre(self):
        store = Store(self.db)
        store.add_project(Project("p1", "Nome " + FAKE, "owner/repo", "dev/x"))
        task_id = store.create_task(project_id="p1", agent_id="orchestrator",
                                    title="t", kind="implement")
        approval_id = store.request_approval(task_id, "implement")
        store.decide_approval(approval_id, "reject",
                              decided_by="eu " + FAKE, reason="motivo " + FAKE)
        store.close()
        rc, out, _ = self.run_cli("approvals")
        self.assertEqual(rc, 0)
        self.assertNotIn(FAKE, out)
        self.assertIn("[REDACTED]", out)
        rc, out, _ = self.run_cli(
            "add-project", "--id", "p2", "--name", "N " + FAKE,
            "--repository", "owner/repo2", "--branch", "dev/y")
        self.assertEqual(rc, 0)
        self.assertNotIn(FAKE, out)

    def test_erro_redige_e_nao_vaza(self):
        rc, _, err = self.run_cli("create-cycle", "--project", FAKE,
                                  "--cycle-id", "c1")
        self.assertEqual(rc, 2)
        self.assertNotIn(FAKE, err)

    def test_dashboard_recusa_banco_e_extensao_errada(self):
        self.run_cli("init")
        for target in (self.db, self.root / "importante.txt"):
            if target.suffix == ".txt":
                target.write_text("original", encoding="utf-8")
            rc, _, err = self.run_cli("dashboard", "--output", str(target))
            self.assertEqual(rc, 2, err)
        self.assertTrue(self.db.read_bytes().startswith(b"SQLite format 3"))
        self.assertEqual((self.root / "importante.txt").read_text(), "original")

    def test_dashboard_recusa_symlink_e_hardlink_do_banco(self):
        self.run_cli("init")
        link = self.root / "painel.html"
        try:
            link.symlink_to(self.db)
        except OSError:
            self.skipTest("symlink indisponivel")
        rc, _, _ = self.run_cli("dashboard", "--output", str(link))
        self.assertEqual(rc, 2)
        link.unlink()
        try:
            link.hardlink_to(self.db)
        except OSError:
            self.skipTest("hardlink indisponivel")
        rc, _, _ = self.run_cli("dashboard", "--output", str(link))
        self.assertEqual(rc, 2)
        self.assertTrue(self.db.read_bytes().startswith(b"SQLite format 3"))

    def test_dashboard_html_normal_e_regeneracao(self):
        output = self.root / "painel.html"
        for _ in range(2):
            rc, out, err = self.run_cli("dashboard", "--output", str(output))
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out)["dashboard"], str(output))
        self.assertIn("Lume Fábrica", output.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
