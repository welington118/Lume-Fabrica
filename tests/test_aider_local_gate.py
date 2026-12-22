"""Adapter aider local fiel: gate eliminatório, escopo, ambiente limpo.

Nenhum binário real: runner falso captura argv/env; aider não é
instalado nem executado.  Valores fictícios montados por concatenação
p/ o auto-audit da cópia não marcar o próprio teste.
"""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

from lume_fabrica.executors import (  # noqa: E402
    AIDER_SAFE_FLAGS, AiderExecutor, ExecutionRequest, ExecutionStatus,
    IsolationProof, clean_aider_environment, run_gated)
from lume_fabrica.models import Project  # noqa: E402
from lume_fabrica.store import Store  # noqa: E402

PROOF = IsolationProof(True, True, "sandbox-fake-teste")


class FakeRunner:
    def __init__(self, stdout="feito. Cost: $0.00"):
        self.calls = []
        self.stdout = stdout

    def __call__(self, argv, cwd, timeout, env=None):
        self.calls.append((argv, cwd, timeout, env))
        return subprocess.CompletedProcess(argv, 0, self.stdout, "")


class AiderLocalGateTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "Main.kt").write_text("x")
        (self.root / "Outro.kt").write_text("y")

    def request(self, **kw):
        kw.setdefault("allow_unknown_cost", True)
        kw.setdefault("requires_approval", False)
        kw.setdefault("files", ("Main.kt",))
        kw.setdefault("model", "ollama_chat/modelo-local")
        kw.setdefault("current_branch", "dev/fabrica-local")
        kw.setdefault("target_branch", "dev/fabrica-local")
        return ExecutionRequest(kw.pop("task_id", 1), "corrigir X",
                                str(self.root), **kw)

    def aider(self, runner=None, **kw):
        kw.setdefault("which", lambda _: "/fake/aider")
        kw.setdefault("changed_files", lambda _wd: ("Main.kt",))
        return AiderExecutor(runner=runner or FakeRunner(), **kw)

    def test_sem_isolamento_recusa_mesmo_com_optin_de_custo(self):
        runner = FakeRunner()
        result = self.aider(runner, isolated_root=self.root).execute(
            self.request())
        self.assertEqual(result.status, ExecutionStatus.BLOCKED_POLICY)
        self.assertIn("isolamento", result.error)
        self.assertEqual(runner.calls, [])
        self.assertEqual(result.evidence.cost_source, "not_run")

    def test_isolamento_parcial_ou_sem_evidencia_recusa(self):
        for proof in (IsolationProof(True, False, "ev"),
                      IsolationProof(False, True, "ev"),
                      IsolationProof(True, True, "  "),
                      IsolationProof("sim", True, "ev")):
            runner = FakeRunner()
            result = self.aider(runner, isolation=proof,
                                isolated_root=self.root).execute(
                                    self.request())
            self.assertEqual(result.status, ExecutionStatus.BLOCKED_POLICY,
                             msg=str(proof))
            self.assertEqual(runner.calls, [])

    def test_binario_ausente_unavailable_honesto(self):
        runner = FakeRunner()
        result = self.aider(runner, which=lambda _: None,
                            isolation=PROOF,
                            isolated_root=self.root).execute(self.request())
        self.assertEqual(result.status, ExecutionStatus.UNAVAILABLE)
        self.assertEqual(runner.calls, [])

    def test_workdir_precisa_ser_exatamente_a_copia_isolada(self):
        for isolated in (None, self.root / "sub", Path(tempfile.mkdtemp())):
            runner = FakeRunner()
            result = self.aider(runner, isolation=PROOF,
                                isolated_root=isolated).execute(
                                    self.request())
            self.assertEqual(result.status, ExecutionStatus.BLOCKED_POLICY,
                             msg=str(isolated))
            self.assertEqual(runner.calls, [])

    def test_modelo_precisa_ser_local_ollama_chat(self):
        for model in ("", "gpt-4o", "openai/gpt-4o", "ollama_chat/",
                      "ollama_chat/com espaco", "ollama/modelo"):
            runner = FakeRunner()
            result = self.aider(runner, isolation=PROOF,
                                isolated_root=self.root).execute(
                                    self.request(model=model))
            self.assertEqual(result.status, ExecutionStatus.BLOCKED_POLICY,
                             msg=model)
            self.assertEqual(runner.calls, [])

    def test_escopo_so_arquivos_do_request_na_copia(self):
        (self.root / ".env").write_text("x")
        (self.root / "link.kt").symlink_to(self.root / "Main.kt")
        (self.root / "pasta").mkdir()
        for files in ((), ("Main.kt", "Main.kt"), ("NaoExiste.kt",),
                      (".env",), ("link.kt",), ("pasta",),
                      ("Main.kt", "chave.pem")):
            runner = FakeRunner()
            result = self.aider(runner, isolation=PROOF,
                                isolated_root=self.root).execute(
                                    self.request(files=files))
            self.assertEqual(result.status, ExecutionStatus.BLOCKED_POLICY,
                             msg=str(files))
            self.assertEqual(runner.calls, [])

    def test_argv_exato_e_ambiente_limpo_sem_chave_paga(self):
        runner = FakeRunner()
        fake_key = "sk-" + "ficticio1234567890"
        dirty = {"OPENAI_API_KEY": fake_key, "ANTHROPIC_API_KEY": fake_key,
                 "GITHUB_TOKEN": fake_key, "SSH_AUTH_SOCK": "/tmp/agent",
                 "HOME": "/home/usuario-real", "PATH": "/usr/bin:/bin"}
        with mock.patch.dict(os.environ, dirty, clear=True):
            result = self.aider(runner, isolation=PROOF,
                                isolated_root=self.root).execute(
                                    self.request(files=("Main.kt",
                                                        "Outro.kt")))
        self.assertTrue(result.ok)
        argv, cwd, timeout, env = runner.calls[0]
        self.assertEqual(argv, ("/fake/aider", *AIDER_SAFE_FLAGS,
                                "--model", "ollama_chat/modelo-local",
                                "--message", "corrigir X",
                                "Main.kt", "Outro.kt"))
        self.assertNotIn("--yes-always", argv)
        self.assertEqual(cwd, str(self.root))
        for leaked in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY",
                       "GITHUB_TOKEN", "SSH_AUTH_SOCK"):
            self.assertNotIn(leaked, env)
        self.assertNotIn(fake_key, env.values())
        self.assertEqual(env["HOME"], str(self.root))
        self.assertEqual(env["OLLAMA_API_BASE"], "http://127.0.0.1:11434")
        self.assertEqual(env["PATH"], "/usr/bin:/bin")

    def test_clean_environment_allowlist(self):
        env = clean_aider_environment(
            "/copia", {"PATH": "/bin", "AWS_SECRET_ACCESS_KEY": "x",
                       "LANG": "pt_BR.UTF-8", "QUALQUER": "y"})
        self.assertEqual(env["PATH"], "/bin")
        self.assertEqual(env["LANG"], "pt_BR.UTF-8")
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", env)
        self.assertNotIn("QUALQUER", env)
        self.assertTrue(env["XDG_CONFIG_HOME"].startswith("/copia/"))

    def test_gate_nao_pede_nem_consume_aprovacao(self):
        store = Store(self.root / "fabrica.db")
        self.addCleanup(store.close)
        store.add_project(Project(
            id="p", name="P", repository="welington118/Lume-Fabrica",
            authorized_branch="dev", local_path=str(self.root)))
        task_id = store.create_task(
            project_id="p", agent_id="kotlin-java", title="t",
            kind="implement")
        runner = FakeRunner()
        result = run_gated(
            store, self.aider(runner, isolated_root=self.root),
            self.request(task_id=task_id, requires_approval=True))
        self.assertEqual(result.status, ExecutionStatus.BLOCKED_POLICY)
        self.assertEqual(runner.calls, [])
        self.assertEqual(store.status()["approvals_by_status"], {})

    def test_alteracao_fora_do_escopo_nao_e_aceita(self):
        runner = FakeRunner()
        result = self.aider(
            runner, isolation=PROOF, isolated_root=self.root,
            changed_files=lambda _wd: ("Main.kt", "Criado.kt")).execute(
                self.request())
        self.assertEqual(result.status, ExecutionStatus.BLOCKED_POLICY)
        self.assertIn("Criado.kt", result.error)
        self.assertEqual(result.evidence.files_changed,
                         ("Main.kt", "Criado.kt"))
        # Dentro do escopo, sucesso normal.
        ok = self.aider(FakeRunner(), isolation=PROOF,
                        isolated_root=self.root,
                        changed_files=lambda _wd: ("Main.kt",)).execute(
                            self.request())
        self.assertTrue(ok.ok)


if __name__ == "__main__":
    unittest.main()
