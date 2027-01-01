"""Opcao (a) ignored-entries: .git da raiz e __pycache__ nao
incompletam; .git aninhado, build, node_modules e .gradle sim."""
import tempfile
import unittest
from pathlib import Path

from lume_fabrica.orchestrator import analyze_project_path


class IgnoredBenignoTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "proj"
        self.root.mkdir()
        (self.root / "ok.txt").write_text("ok\n", encoding="utf-8")

    def test_git_raiz_e_pycache_benignos(self):
        (self.root / ".git").mkdir()
        (self.root / "__pycache__").mkdir()
        sub = self.root / "src"
        sub.mkdir()
        (sub / "__pycache__").mkdir()
        a = analyze_project_path(self.root)
        self.assertIs(a["complete"], True)
        self.assertEqual(a["incomplete_reasons"], [])
        self.assertEqual(a["ignored_entries"], 0)
        self.assertEqual(a["benign_ignored_entries"], 3)

    def test_build_node_modules_gradle_incompletam(self):
        for name in ("build", "node_modules", ".gradle"):
            with self.subTest(name=name):
                folder = self.root / name
                folder.mkdir()
                a = analyze_project_path(self.root)
                self.assertIs(a["complete"], False)
                self.assertIn("ignored-entries",
                              a["incomplete_reasons"])
                self.assertEqual(a["ignored_entries"], 1)
                folder.rmdir()

    def test_git_aninhado_incompleta(self):
        sub = self.root / "vendor"
        sub.mkdir()
        (sub / ".git").mkdir()
        a = analyze_project_path(self.root)
        self.assertIs(a["complete"], False)
        self.assertEqual(a["ignored_entries"], 1)
        self.assertEqual(a["benign_ignored_entries"], 0)


if __name__ == "__main__":
    unittest.main()
