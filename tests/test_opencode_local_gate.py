"""Adapter opencode local fiel: gate eliminatório, deny-first, env limpo.

Nenhum binário real: runner falso captura argv/env; opencode não é
instalado nem executado.  Valores fictícios montados por concatenação
p/ o auto-audit da cópia não marcar o próprio teste.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

from lume_fabrica.executors import (  # noqa: E402
    OPENCODE_SAFE_FLAGS, ExecutionRequest, ExecutionStatus,
    IsolationProof, OpenCodeExecutor, clean_opencode_environment,
    opencode_permission_config, run_gated)
from lume_fabrica.models import Project  # noqa: E402
from lume_fabrica.store import Store  # noqa: E402

PROOF = IsolationProof(True, True, "sandbox-fake-teste")


class FakeRunner:
    def __init__(self, stdout='{"type":"done","cost":0.0}'):
        self.calls = []
        self.stdout = stdout

    def __call__(self, argv, cwd, timeout, env=None):
        self.calls.append((argv, cwd, timeout, env))
        return subprocess.CompletedProcess(argv, 0, self.stdout, "")


class OpenCodeLocalGateTest(unittest.TestCase):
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
        kw.setdefault("model", "ollama/modelo-local")
        kw.setdefault("current_branch", "dev/fabrica-local")
        kw.setdefault("target_branch", "dev/fabrica-local")
        return ExecutionRequest(kw.pop("task_id", 1), "corrigir X",
                                str(self.root), **kw)

    def opencode(self, runner=None, **kw):
        kw.setdefault("which", lambda _: "/fake/opencode")
        kw.setdefault("pinned_version", "1.2.3")
        kw.setdefault("changed_files", lambda _wd: ("Main.kt",))
        return OpenCodeExecutor(runner=runner or FakeRunner(), **kw)

    def gated(self, runner=None, **kw):
        kw.setdefault("isolation", PROOF)
        kw.setdefault("isolated_root", self.root)
        return self.opencode(runner, **kw)

    def test_sem_isolamento_recusa_mesmo_com_optin_de_custo(self):
        runner = FakeRunner()
        result = self.opencode(runner, isolated_root=self.root).execute(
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
            result = self.gated(runner, isolation=proof).execute(
                self.request())
            self.assertEqual(result.status, ExecutionStatus.BLOCKED_POLICY,
                             msg=str(proof))
            self.assertEqual(runner.calls, [])

    def test_binario_ausente_unavailable_honesto(self):
        runner = FakeRunner()
        result = self.gated(runner, which=lambda _: None).execute(
            self.request())
        self.assertEqual(result.status, ExecutionStatus.UNAVAILABLE)
        self.assertEqual(runner.calls, [])

    def test_versao_precisa_ser_pinada(self):
        for pinned in ("", "latest", "1.2", "v1.2.3", "1.2.3; rm"):
            runner = FakeRunner()
            result = self.gated(runner, pinned_version=pinned).execute(
                self.request())
            self.assertEqual(result.status, ExecutionStatus.BLOCKED_POLICY,
                             msg=pinned)
            self.assertIn("pinada", result.error)
            self.assertEqual(runner.calls, [])

    def test_workdir_precisa_ser_exatamente_a_copia_isolada(self):
        for isolated in (None, self.root / "sub", Path(tempfile.mkdtemp())):
            runner = FakeRunner()
            result = self.gated(runner, isolated_root=isolated).execute(
                self.request())
            self.assertEqual(result.status, ExecutionStatus.BLOCKED_POLICY,
                             msg=str(isolated))
            self.assertEqual(runner.calls, [])

    def test_modelo_precisa_ser_local_ollama(self):
        for model in ("", "gpt-4o", "openai/gpt-4o", "ollama/",
                      "ollama/com espaco", "ollama_chat/modelo",
                      "opencode/modelo-free"):
            runner = FakeRunner()
            result = self.gated(runner).execute(self.request(model=model))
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
            result = self.gated(runner).execute(self.request(files=files))
            self.assertEqual(result.status, ExecutionStatus.BLOCKED_POLICY,
                             msg=str(files))
            self.assertEqual(runner.calls, [])

    def test_argv_exato_sem_auto_e_ambiente_limpo_deny_first(self):
        runner = FakeRunner()
        fake_key = "sk-" + "ficticio1234567890"
        dirty = {"OPENAI_API_KEY": fake_key, "ANTHROPIC_API_KEY": fake_key,
                 "GITHUB_TOKEN": fake_key, "SSH_AUTH_SOCK": "/tmp/agent",
                 "HOME": "/home/usuario-real", "PATH": "/usr/bin:/bin",
                 "OPENCODE_CONFIG_CONTENT": '{"permission":{"*":"allow"}}'}
        with mock.patch.dict(os.environ, dirty, clear=True):
            result = self.gated(runner).execute(
                self.request(files=("Main.kt", "Outro.kt")))
        self.assertTrue(result.ok)
        argv, cwd, timeout, env = runner.calls[0]
        self.assertEqual(argv, ("/fake/opencode", "run", "corrigir X",
                                *OPENCODE_SAFE_FLAGS,
                                "--model", "ollama/modelo-local",
                                "--file", "Main.kt",
                                "--file", "Outro.kt"))
        self.assertNotIn("--auto", argv)
        self.assertEqual(cwd, str(self.root))
        for leaked in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY",
                       "GITHUB_TOKEN", "SSH_AUTH_SOCK"):
            self.assertNotIn(leaked, env)
        self.assertNotIn(fake_key, env.values())
        self.assertEqual(env["HOME"], str(self.root))
        self.assertEqual(env["OLLAMA_API_BASE"], "http://127.0.0.1:11434")
        # Config do usuário NÃO é herdada: vale a deny-first da Fábrica.
        config = json.loads(env["OPENCODE_CONFIG_CONTENT"])
        permission = config["permission"]
        self.assertEqual(permission["*"], "deny")
        self.assertEqual(permission["bash"], "deny")
        self.assertEqual(permission["external_directory"], "deny")
        self.assertEqual(permission["webfetch"], "deny")
        self.assertEqual(permission["edit"],
                         {"*": "deny", "Main.kt": "allow",
                          "Outro.kt": "allow"})

    def test_permission_config_deny_first(self):
        permission = opencode_permission_config(("a/b.kt",))["permission"]
        self.assertEqual(permission["read"], "allow")
        for denied in ("bash", "external_directory", "webfetch",
                       "websearch", "codesearch", "task", "skill", "lsp"):
            self.assertEqual(permission[denied], "deny", msg=denied)
        self.assertEqual(permission["edit"]["*"], "deny")
        self.assertEqual(permission["edit"]["a/b.kt"], "allow")
        env = clean_opencode_environment(
            "/copia", ("a/b.kt",),
            {"PATH": "/bin", "AWS_SECRET_ACCESS_KEY": "x"})
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", env)
        self.assertTrue(env["XDG_DATA_HOME"].startswith("/copia/"))

    def test_custo_json_por_evento_maior_valor_e_malformado(self):
        runner = FakeRunner(stdout="\n".join([
            '{"type":"step","part":{"cost":0.10}}',
            "linha nao json",
            '{"type":"step","cost":1.25}',
            '{"type":"done","cost":0.0}']))
        result = self.gated(runner).execute(
            self.request(max_cost_usd=0.0))
        self.assertEqual(result.status, ExecutionStatus.BLOCKED_COST)
        self.assertEqual(result.evidence.cost_usd, 1.25)
        # Custo negativo/NaN é reporte malformado: nunca aceito.
        for stdout in ('{"cost":-5}', '{"cost":NaN}'):
            result = self.gated(FakeRunner(stdout=stdout)).execute(
                self.request(max_cost_usd=0.0))
            self.assertEqual(result.status, ExecutionStatus.BLOCKED_COST,
                             msg=stdout)
            self.assertIsNone(result.evidence.cost_usd)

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
            store, self.opencode(runner, isolated_root=self.root),
            self.request(task_id=task_id, requires_approval=True))
        self.assertEqual(result.status, ExecutionStatus.BLOCKED_POLICY)
        self.assertEqual(runner.calls, [])
        self.assertEqual(store.status()["approvals_by_status"], {})

    def test_alteracao_fora_do_escopo_nao_e_aceita(self):
        runner = FakeRunner()
        result = self.gated(
            runner,
            changed_files=lambda _wd: ("Main.kt", "Criado.kt")).execute(
                self.request())
        self.assertEqual(result.status, ExecutionStatus.BLOCKED_POLICY)
        self.assertIn("Criado.kt", result.error)
        ok = self.gated(
            FakeRunner(),
            changed_files=lambda _wd: ("Main.kt",)).execute(
                self.request())
        self.assertTrue(ok.ok)


if __name__ == "__main__":
    unittest.main()
