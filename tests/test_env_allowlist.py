"""Allowlist de ambiente dos executores (fake runner; nada real roda).

Fecha a fuga em que runner antigo de 3 args ignorava o ambiente limpo
e o processo filho herdava o ambiente inteiro do pai, com segredos.
"""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

from lume_fabrica import executors
from lume_fabrica.executors import (
    EXECUTOR_ENV_ALLOWLIST, AiderExecutor, ExecutionRequest,
    ExecutionStatus, IsolationProof, SubprocessExecutor,
    clean_executor_environment)

SECRET = "placeholder"  # fictício; reconhecido pela auditoria


class EnvAllowlistTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "Main.kt").write_text("fun main() {}")

    def request(self, **kw):
        kw.setdefault("allow_unknown_cost", True)
        kw.setdefault("files", ("Main.kt",))
        kw.setdefault("model", "ollama_chat/modelo-local")
        kw.setdefault("current_branch", "dev/fabrica-local")
        kw.setdefault("target_branch", "dev/fabrica-local")
        return ExecutionRequest(1, "corrigir X", str(self.root), **kw)

    def aider(self, runner, **kw):
        kw.setdefault("isolation",
                      IsolationProof(True, True, "sandbox-fake-teste"))
        kw.setdefault("isolated_root", self.root)
        kw.setdefault("changed_files", lambda _wd: ("Main.kt",))
        return AiderExecutor(runner=runner, which=lambda _: "/fake", **kw)

    def test_runner_3_args_recusado_sem_spawn(self):
        calls = []

        def old_runner(argv, cwd, timeout):
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, "ok", "")

        with mock.patch.dict("os.environ", {"OPENAI_API_KEY": SECRET}):
            result = self.aider(old_runner).execute(self.request())
        self.assertEqual(result.status, ExecutionStatus.BLOCKED_POLICY)
        self.assertIn("runner não aceita env", result.error)
        self.assertEqual(calls, [])

    def test_runner_4_args_recebe_so_allowlist(self):
        seen = {}

        def runner(argv, cwd, timeout, env):
            seen.update(env)
            return subprocess.CompletedProcess(argv, 0, "Cost: $0", "")

        with mock.patch.dict("os.environ", {
                "OPENAI_API_KEY": SECRET, "GITHUB_TOKEN": SECRET,
                "SSH_AUTH_SOCK": "/tmp/agent", "HOME": "/home/real"}):
            result = self.aider(runner).execute(self.request())
        self.assertTrue(result.ok)
        self.assertLessEqual(set(seen), EXECUTOR_ENV_ALLOWLIST)
        self.assertNotIn(SECRET, seen.values())
        self.assertEqual(seen["HOME"], str(self.root))
        self.assertEqual(seen["OLLAMA_API_BASE"], "http://127.0.0.1:11434")

    def test_base_subprocess_tambem_nao_herda(self):
        class Generic(SubprocessExecutor):
            name = "generic"
            binary = "generic"
            cost_mode = executors.CostMode.ZERO

            def build_command(self, request):
                return ("generic",)

        seen = {}

        def runner(argv, cwd, timeout, env):
            seen.update(env)
            return subprocess.CompletedProcess(argv, 0, "", "")

        with mock.patch.dict("os.environ", {"AWS_SECRET_ACCESS_KEY": SECRET}):
            result = Generic(runner=runner,
                             which=lambda _: "/fake").execute(
                                 self.request(model=""))
        self.assertTrue(result.ok)
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", seen)
        self.assertLessEqual(set(seen), EXECUTOR_ENV_ALLOWLIST)

    def test_extra_nao_injeta_nem_sobrescreve(self):
        for extra in ({"OPENAI_API_KEY": SECRET},
                      {"HOME": "/home/real"},
                      {"PATH": "/tmp/evil"},
                      {"OLLAMA_API_BASE": "https://exemplo.invalid"},
                      {"OPENCODE_CONFIG_CONTENT": 123}):
            with self.assertRaises(ValueError, msg=str(extra)):
                clean_executor_environment(str(self.root), {}, extra)
        ok = clean_executor_environment(
            str(self.root), {}, {"OPENCODE_CONFIG_CONTENT": "{}"})
        self.assertEqual(ok["OPENCODE_CONFIG_CONTENT"], "{}")

    def test_path_herdado_sem_relativo(self):
        env = clean_executor_environment(
            str(self.root),
            {"PATH": ".:bin:/usr/bin::/bin:/usr/bin", "LANG": "pt_BR.UTF-8"})
        self.assertEqual(env["PATH"], "/usr/bin:/bin")
        env = clean_executor_environment(str(self.root), {"PATH": ".:bin"})
        self.assertEqual(env["PATH"], "/usr/local/bin:/usr/bin:/bin")

    def test_ambiente_montado_fora_da_allowlist_recusado(self):
        class Rogue(AiderExecutor):
            def build_environment(self, request):
                env = super().build_environment(request)
                env["GITHUB_TOKEN"] = SECRET
                return env

        calls = []

        def runner(argv, cwd, timeout, env):
            calls.append(env)
            return subprocess.CompletedProcess(argv, 0, "ok", "")

        rogue = Rogue(runner=runner, which=lambda _: "/fake",
                      isolation=IsolationProof(True, True, "fake"),
                      isolated_root=self.root, changed_files=lambda _wd: ("Main.kt",))
        result = rogue.execute(self.request())
        self.assertEqual(result.status, ExecutionStatus.BLOCKED_POLICY)
        self.assertIn("GITHUB_TOKEN", result.error)
        self.assertNotIn(SECRET, result.error)
        self.assertEqual(calls, [])

    def test_default_runner_env_none_nao_herda(self):
        # Sem executar binário real: subprocess.run é substituído e só
        # conferimos o env que seria passado ao filho.
        captured = {}

        def fake_run(argv, **kw):
            captured.update(kw)
            return subprocess.CompletedProcess(argv, 0, "", "")

        with mock.patch.dict("os.environ", {"OPENAI_API_KEY": SECRET}), \
                mock.patch.object(executors.subprocess, "run", fake_run):
            executors._default_runner(("generic",), str(self.root), 5)
            with self.assertRaises(ValueError):
                executors._default_runner(
                    ("generic",), str(self.root), 5,
                    {"HOME": str(self.root), "OPENAI_API_KEY": SECRET})
        self.assertNotIn("OPENAI_API_KEY", captured["env"])
        self.assertLessEqual(set(captured["env"]), EXECUTOR_ENV_ALLOWLIST)
        self.assertFalse(captured["shell"])


if __name__ == "__main__":
    unittest.main()
