"""Testes das correções locais: scanner, branch, claim, backoff, add_project.

Segredos fictícios são montados por concatenação p/ o próprio arquivo de
teste não ser marcado pelo scanner.
"""
import sqlite3
import sys
import tempfile
import threading
import unittest
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

from lume_fabrica.models import Project, TaskStatus
from lume_fabrica.security import (
    PolicyError, assert_branch_writable, normalize_branch,
    scan_path_for_secrets, scan_text_for_secrets,
)
from lume_fabrica.store import Store, retry_delay_seconds

PROJECT = Project(id="lume-launcher", name="Lume Launcher",
                  repository="welington118/Lume2-Launcher", authorized_branch="dev/isolada")


class BranchProtectionTest(unittest.TestCase):
    def test_case_and_ref_variants_blocked(self):
        for branch in ("main", "MAIN", "Main", " main ", "PLAY", "play", "Play",
                       "master", "MASTER", "refs/heads/main", "refs/heads/PLAY",
                       "refs/remotes/origin/main", "refs/remotes/origin/Play",
                       "origin/main", "origin/PLAY", "upstream/master"):
            with self.assertRaises(PolicyError, msg=branch):
                assert_branch_writable(branch)

    def test_legit_branches_allowed(self):
        for branch in ("lume-fabrica/lume-launcher", "feature/main", "dev/play-2",
                       "main-foo", "release/1.0", "refs/heads/feature/x"):
            assert_branch_writable(branch)  # não levanta

    def test_protected_branch_and_empty_blocked(self):
        with self.assertRaises(PolicyError):
            assert_branch_writable("refs/heads/main")
        with self.assertRaises(PolicyError):
            assert_branch_writable("  ")
        self.assertEqual(normalize_branch("refs/remotes/origin/MAIN"), "main")


class SecretScannerTest(unittest.TestCase):
    def test_new_token_formats(self):
        cases = {
            "github-fine-grained-token": "github" + "_pat_" + "A" * 30,
            "gitlab-token": "glpat" + "-" + "B" * 25,
            "google-api-key": "AIza" + "C" * 35,
            "slack-token": "xoxb" + "-" + "1234567890abcd",
            "stripe-live-key": "sk" + "_live_" + "D" * 24,
            "aws-access-key": "ASIA" + "E" * 16,
            "private" + "-key": "-----BEGIN ENCRYPTED " + "PRIVATE KEY-----",
            "jwt": "eyJ" + "a" * 12 + ".eyJ" + "b" * 12 + "." + "c" * 12,
        }
        for kind, text in cases.items():
            self.assertIn(kind, scan_text_for_secrets(text), kind)

    def test_generic_assignment_unquoted_and_camelcase(self):
        self.assertIn("generic-secret-assignment",
                      scan_text_for_secrets("PASSWORD=" + "segredo-real-123"))
        self.assertIn("generic-secret-assignment",
                      scan_text_for_secrets('client_secret: "' + "valor-real-456" + '"'))
        self.assertIn("generic-secret-assignment",
                      scan_text_for_secrets("api" + "Key = '" + "chave-real-789" + "'"))

    def test_placeholders_not_flagged(self):
        for text in ('password = "changeme"', "api_key = '${API_KEY}'",
                     'token = "your-token-here"', 'secret = "example"'):
            self.assertNotIn("generic-secret-assignment",
                             scan_text_for_secrets(text), text)

    def test_sensitive_files_binary_and_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "build" / "proj"  # raiz sob pasta "build"
            (root / "app").mkdir(parents=True)
            (root / "app" / "google-services.json").write_text("{}")
            (root / "release.jks").write_bytes(b"\x00\x01\x02binario")
            (root / ".env").write_text("X=1\n")
            (root / ".env.example").write_text("X=\n")
            (root / "blob.bin").write_bytes(b"\xff\xfe" + b"ghp_" + b"a" * 30)
            outside = Path(tmp) / "fora.txt"
            outside.write_text("ghp_" + "b" * 30)
            (root / "link.txt").symlink_to(outside)
            findings = {(f["path"], f["kind"]) for f in scan_path_for_secrets(root)}
            self.assertIn(("app/google-services.json", "sensitive-file"), findings)
            self.assertIn(("release.jks", "sensitive-file"), findings)
            self.assertIn((".env", "sensitive-file"), findings)
            self.assertNotIn((".env.example", "sensitive-file"), findings)
            self.assertIn(("blob.bin", "github-token"), findings)
            self.assertIn(("link.txt", "symlink-outside-root"), findings)
            self.assertFalse(any(k == "github-token" and p == "link.txt"
                                 for p, k in findings))

    def test_truncation_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for i in range(5):
                (root / f"f{i}.txt").write_text("ok\n")
            kinds = [f["kind"] for f in scan_path_for_secrets(root, max_files=2)]
            self.assertIn("scan-truncated", kinds)


class StoreFixesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "fabrica.db"
        self.store = Store(self.db)
        self.store.add_project(PROJECT)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def _task(self, **kw):
        return self.store.create_task(project_id=PROJECT.id, agent_id="diagnostics",
                                      title="T", kind="diagnose", **kw)

    def test_atomic_claim_concurrent_workers(self):
        task_id = self._task()
        results, lock = [], threading.Lock()

        def worker():
            store = Store(self.db)
            try:
                claimed = store.claim_next_task()
                with lock:
                    results.append(claimed.id if claimed else None)
            finally:
                store.close()

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(results.count(task_id), 1)   # exatamente um vencedor
        self.assertEqual(results.count(None), 7)
        self.assertEqual(self.store.get_task(task_id).attempts, 1)

    def test_retry_backoff_blocks_until_due(self):
        self.assertEqual([retry_delay_seconds(n) for n in (1, 2, 3, 10)],
                         [30, 60, 120, 3600])
        task_id = self._task(max_attempts=3)
        self.assertEqual(self.store.claim_next_task().id, task_id)
        self.assertEqual(self.store.fail_task(task_id, "falha transitória"),
                         TaskStatus.PENDING)
        task = self.store.get_task(task_id)
        self.assertIsNotNone(task.next_attempt_at)
        self.assertIsNone(self.store.claim_next_task())  # em backoff, fora da fila
        # Vence o backoff (simula passagem do tempo) -> volta a ser reivindicável.
        with self.store.db:
            self.store.db.execute(
                "UPDATE tasks SET next_attempt_at='2000-01-01T00:00:00+00:00' WHERE id=?",
                (task_id,))
        self.assertEqual(self.store.claim_next_task().id, task_id)
        # Esgotada: sem next_attempt_at.
        self.store.fail_task(task_id, "de novo", backoff_seconds=0)
        self.assertEqual(self.store.claim_next_task().id, task_id)
        self.assertEqual(self.store.fail_task(task_id, "fim"), TaskStatus.FAILED)
        self.assertIsNone(self.store.get_task(task_id).next_attempt_at)

    def test_add_project_validation(self):
        bad = [
            replace(PROJECT, id=""), replace(PROJECT, id="Com Maiúscula"),
            replace(PROJECT, id="../evil"), replace(PROJECT, id="a/b"),
            replace(PROJECT, name="  "), replace(PROJECT, name="x" * 121),
            replace(PROJECT, repository="https://github.com/a/b"),
            replace(PROJECT, repository="sem-barra"),
            replace(PROJECT, repository="a/../b"),
            replace(PROJECT, repository="a/b.git"),
            replace(PROJECT, authorized_branch=""),
            replace(PROJECT, authorized_branch="branch com espaço"),
            replace(PROJECT, authorized_branch="a..b"),
            replace(PROJECT, authorized_branch="-rf"),
            replace(PROJECT, authorized_branch="HEAD"),
            replace(PROJECT, test_command="./gradlew test\nrm -rf /"),
            replace(PROJECT, id=123),  # tipo errado
        ]
        for project in bad:
            with self.assertRaises(ValueError, msg=repr(project)):
                self.store.add_project(project)

    def test_add_project_idempotent_but_no_silent_overwrite(self):
        self.store.add_project(PROJECT)  # igual: ok, idempotente
        with self.assertRaises(ValueError):
            self.store.add_project(replace(PROJECT, repository="outro/Repo"))
        self.assertEqual(self.store.get_project(PROJECT.id).repository,
                         PROJECT.repository)  # original intacto

    # Fixture legada com FK presente (sonda ddl-residual 2026-12-31).
    def test_old_db_without_next_attempt_at_is_migrated(self):
        old_db = Path(self.tmp.name) / "antigo.db"
        conn = sqlite3.connect(old_db)
        conn.execute("""CREATE TABLE tasks (id INTEGER PRIMARY KEY AUTOINCREMENT,
          project_id TEXT NOT NULL REFERENCES projects(id), agent_id TEXT NOT NULL REFERENCES agents(id), title TEXT NOT NULL,
          kind TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
          attempts INTEGER NOT NULL DEFAULT 0, max_attempts INTEGER NOT NULL DEFAULT 3,
          payload TEXT NOT NULL DEFAULT '{}', result TEXT NOT NULL DEFAULT '{}',
          error TEXT NOT NULL DEFAULT '', idempotency_key TEXT UNIQUE,
          created_at TEXT NOT NULL, updated_at TEXT NOT NULL, started_at TEXT)""")
        conn.commit(); conn.close()
        store = Store(old_db)  # não pode quebrar; adiciona a coluna
        try:
            cols = {r[1] for r in store.db.execute("PRAGMA table_info(tasks)")}
            self.assertIn("next_attempt_at", cols)
        finally:
            store.close()

    def test_gitignore_covers_signing_secrets(self):
        gitignore = (Path(__file__).parents[1] / ".gitignore").read_text()
        for pattern in ("*.jks", "*.keystore", "google-services.json",
                        "keystore.properties"):
            self.assertIn(pattern, gitignore)


if __name__ == "__main__":
    unittest.main()
