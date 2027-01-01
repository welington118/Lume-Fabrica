"""Regressões 2026-12-21: análise sob pasta ignorada e grafias destrutivas.

Antes: analyze_project_path ignorava por caminho absoluto (projeto sob
"build/" retornava 0 arquivos) e assert_command_safe só conhecia
"rm -rf"/"push --force" literais ("rm -fr", "push -f", DROP DATABASE
passavam). Tudo local, sem rede.
"""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.orchestrator import analyze_project_path
from lume_fabrica.security import PolicyError, assert_command_safe


class AnalyzeProjectPathTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)

    def test_root_under_ignored_folder_name_is_analyzed(self):
        root = self.base / "build" / "proj"
        root.mkdir(parents=True)
        (root / "Main.kt").write_text("x", encoding="utf-8")
        (root / "AndroidManifest.xml").write_text("x", encoding="utf-8")
        analysis = analyze_project_path(root)
        self.assertEqual(analysis["files"], 2)
        self.assertTrue(analysis["is_android"])
        self.assertFalse(analysis["truncated"])

    def test_ignored_subfolder_still_ignored(self):
        root = self.base / "proj"
        (root / "build").mkdir(parents=True)
        (root / "build" / "gerado.kt").write_text("x", encoding="utf-8")
        (root / "Main.kt").write_text("x", encoding="utf-8")
        self.assertEqual(analyze_project_path(root)["files"], 1)

    def test_symlink_to_outside_is_skipped_and_reported(self):
        root = self.base / "proj"
        root.mkdir()
        outside = self.base / "fora.kt"
        outside.write_text("x", encoding="utf-8")
        (root / "Main.kt").write_text("x", encoding="utf-8")
        (root / "link.kt").symlink_to(outside)
        analysis = analyze_project_path(root)
        self.assertEqual(analysis["files"], 1)
        self.assertEqual(analysis["symlinks_skipped"], 1)

    def test_root_that_is_a_file(self):
        marker = self.base / "build.gradle.kts"
        marker.write_text("x", encoding="utf-8")
        analysis = analyze_project_path(marker)
        self.assertEqual(analysis["files"], 1)
        self.assertTrue(analysis["is_android"])

    def test_truncation_is_never_silent(self):
        root = self.base / "proj"
        root.mkdir()
        for name in ("a.kt", "b.kt", "c.kt"):
            (root / name).write_text("x", encoding="utf-8")
        analysis = analyze_project_path(root, max_files=2)
        self.assertEqual(analysis["files"], 2)
        self.assertTrue(analysis["truncated"])


class AssertCommandSafeTest(unittest.TestCase):
    def test_destructive_spellings_blocked(self):
        for command in (
            "rm -rf /tmp/x", "rm -fr /tmp/x", "rm -r -f /tmp/x",
            "rm --recursive --force /tmp/x", "sudo rm -rf /",
            "git push -f origin main", "git push --force origin main",
            "git push --force-with-lease origin main",
            "git clean -fdx", "git branch -D feature",
            "git reset --hard HEAD~1", "DROP DATABASE prod;",
            "DROP TABLE users;", "TRUNCATE TABLE users;",
            "mkfs.ext4 /dev/sda", "dd if=img.iso of=/dev/sda",
        ):
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_ordinary_commands_allowed(self):
        for command in (
            "rm arquivo.txt", "rm -r pasta-vazia", "ls -la",
            "git push origin lume-fabrica/x", "git clean -n",
            "git branch -d feature", "git status",
            "./gradlew assembleDebug", "dd if=a of=/dev/null",
            "echo pronto; rm arquivo.txt",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_flags_of_other_command_do_not_contaminate(self):
        # "-f" pertence ao grep, não ao rm da mesma linha.
        assert_command_safe("rm arquivo.txt && grep -f padroes.txt log.txt")

    def test_invalid_command_and_dangerous_blocked(self):
        with self.assertRaises(PolicyError):
            assert_command_safe("")
        with self.assertRaises(PolicyError):
            assert_command_safe(None)  # type: ignore[arg-type]
        with self.assertRaises(PolicyError):
            assert_command_safe("rm -rf /tmp/x")


if __name__ == "__main__":
    unittest.main()
