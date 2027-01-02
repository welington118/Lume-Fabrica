"""Evidência de workspace isolado: snapshot/diff/cópia, sem comando/rede.

Só valores fictícios; segredo falso montado por concatenação p/ o
auto-audit da cópia não marcar o próprio teste.
"""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.executors import (  # noqa: E402
    AiderExecutor, ExecutionEvidence, ExecutionStatus, IsolationProof)
from lume_fabrica.workspace_evidence import (  # noqa: E402
    IsolatedWorkspace, WorkspaceLimits, apply_workspace_diff,
    changed_files_provider, diff_snapshots, prepare_isolated_copy,
    snapshot_workspace)

FAKE_TOKEN = "ghp_" + "A" * 36


def _write(root: Path, relative: str, content: bytes) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return path


class WorkspaceEvidenciaTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "projeto"
        self.root.mkdir()

    def tearDown(self):
        self._tmp.cleanup()

    def test_diff_criado_modificado_removido_inalterado(self):
        _write(self.root, "a.txt", b"um")
        _write(self.root, "sub/b.txt", b"dois")
        _write(self.root, "c.txt", b"tres")
        before = snapshot_workspace(self.root)
        _write(self.root, "a.txt", b"um!")
        _write(self.root, "novo.txt", b"novo")
        (self.root / "c.txt").unlink()
        diff = diff_snapshots(before, snapshot_workspace(self.root))
        self.assertEqual([c.path for c in diff.created], ["novo.txt"])
        self.assertEqual([c.path for c in diff.modified], ["a.txt"])
        self.assertEqual([c.path for c in diff.removed], ["c.txt"])
        self.assertEqual(diff.unchanged_count, 2)  # sub/ + sub/b.txt
        self.assertFalse(diff.incomplete)
        self.assertEqual(diff.changed_paths,
                         ("a.txt", "c.txt", "novo.txt"))
        entry = next(e for e in before.entries if e.path == "a.txt")
        self.assertEqual(entry.sha256, hashlib.sha256(b"um").hexdigest())

    def test_ignore_vcs_build_cache_e_extra(self):
        _write(self.root, ".git/config", b"x")
        _write(self.root, "build/saida.bin", b"x")
        _write(self.root, "__pycache__/m.pyc", b"x")
        _write(self.root, "src/main.py", b"x")
        _write(self.root, "src/main.pyc", b"x")
        _write(self.root, "gerado/x.txt", b"x")
        snap = snapshot_workspace(
            self.root, WorkspaceLimits(extra_ignore_dirs=("gerado",)))
        paths = [e.path for e in snap.entries]
        self.assertEqual(paths, ["src", "src/main.py"])
        self.assertEqual(snap.ignored_count, 5)

    def test_symlink_nao_seguido_e_alvo_mudou(self):
        outside = _write(Path(self._tmp.name), "fora.txt", b"segredo-fora")
        _write(self.root, "real.txt", b"real")
        os.symlink(outside, self.root / "atalho.txt")
        os.symlink(Path(self._tmp.name), self.root / "pasta-atalho")
        before = snapshot_workspace(self.root)
        links = [e for e in before.entries if e.kind == "symlink"]
        self.assertEqual(len(links), 2)
        self.assertTrue(all(e.sha256 is None and e.target_hash
                            for e in links))
        self.assertNotIn("fora.txt", [e.path for e in before.entries])
        (self.root / "atalho.txt").unlink()
        os.symlink(self.root / "real.txt", self.root / "atalho.txt")
        diff = diff_snapshots(before, snapshot_workspace(self.root))
        self.assertEqual([c.path for c in diff.modified], ["atalho.txt"])

    def test_sensivel_nunca_lido_nem_copiado(self):
        _write(self.root, ".env", b"CHAVE=" + b"F" * 20)
        _write(self.root, "app.key", b"F" * 20)
        _write(self.root, "codigo.py", b"x = 1\n")
        before = snapshot_workspace(self.root)
        sensitive = [e for e in before.entries if e.sensitive]
        self.assertEqual(len(sensitive), 2)
        self.assertTrue(all(e.sha256 is None
                            and e.note == "sensitive-not-read"
                            for e in sensitive))
        # Mesmo tamanho, conteúdo trocado: não verificado, não inalterado.
        _write(self.root, ".env", b"CHAVE=" + b"G" * 20)
        diff = diff_snapshots(before, snapshot_workspace(self.root))
        self.assertIn(".env", [c.path for c in diff.unverified])
        self.assertTrue(diff.incomplete)
        dest = Path(self._tmp.name) / "copia"
        copy = prepare_isolated_copy(self.root, dest)
        self.assertTrue(copy.verified)
        self.assertEqual(copy.excluded, (".env", "app.key"))
        self.assertFalse((dest / ".env").exists())
        self.assertEqual((dest / "codigo.py").read_bytes(), b"x = 1\n")

    def test_tetos_quantidade_tamanho_orcamento_profundidade(self):
        for index in range(5):
            _write(self.root, f"f{index}.txt", b"1234567890")
        snap = snapshot_workspace(self.root, WorkspaceLimits(max_files=3))
        self.assertTrue(snap.truncated)
        self.assertEqual(len(snap.entries), 3)
        self.assertGreaterEqual(snap.skipped_count, 2)
        snap = snapshot_workspace(
            self.root, WorkspaceLimits(max_file_bytes=5))
        self.assertTrue(all(e.sha256 is None and e.note == "oversized"
                            for e in snap.entries))
        snap = snapshot_workspace(
            self.root, WorkspaceLimits(max_total_bytes=25))
        self.assertTrue(snap.truncated)
        self.assertTrue(any(e.note == "budget-exceeded"
                            for e in snap.entries))
        _write(self.root, "a/b/c/d.txt", b"x")
        snap = snapshot_workspace(self.root, WorkspaceLimits(max_depth=2))
        self.assertTrue(snap.truncated)
        self.assertNotIn("a/b/c/d.txt", [e.path for e in snap.entries])
        # Cópia com arquivo acima do teto é recusada, não parcial.
        with self.assertRaises(ValueError):
            prepare_isolated_copy(
                self.root, Path(self._tmp.name) / "copia",
                WorkspaceLimits(max_file_bytes=5))

    def test_segredo_no_caminho_redigido_no_relatorio(self):
        _write(self.root, f"nota-{FAKE_TOKEN}.txt", b"x")
        before = snapshot_workspace(self.root)
        _write(self.root, f"nota-{FAKE_TOKEN}.txt", b"y")
        diff = diff_snapshots(before, snapshot_workspace(self.root))
        report = json.dumps({"snap": before.to_dict(),
                             "diff": diff.to_dict()})
        self.assertNotIn(FAKE_TOKEN, report)
        self.assertIn("[REDACTED]", report)
        self.assertNotIn(FAKE_TOKEN, repr(before.entries))

    def test_copia_isolada_origem_intacta_e_recusas(self):
        script = _write(self.root, "run.sh", b"#!/bin/sh\n")
        script.chmod(0o755)
        _write(self.root, "src/main.py", b"antes")
        os.symlink(self.root / "src/main.py", self.root / "atalho")
        dest = Path(self._tmp.name) / "copia"
        copy = prepare_isolated_copy(self.root, dest)
        self.assertTrue(copy.verified)
        self.assertEqual(copy.excluded, ("atalho",))
        self.assertTrue(os.access(dest / "run.sh", os.X_OK))
        _write(dest, "src/main.py", b"depois")
        self.assertEqual((self.root / "src/main.py").read_bytes(), b"antes")
        with self.assertRaises(ValueError):  # destino não vazio
            prepare_isolated_copy(self.root, dest)
        with self.assertRaises(ValueError):  # destino dentro da origem
            prepare_isolated_copy(self.root, self.root / "copia")
        with self.assertRaises(ValueError):  # raiz symlink recusada
            snapshot_workspace(self.root / "atalho")

    def test_contexto_temporario_diff_e_limpeza(self):
        _write(self.root, "a.txt", b"um")
        with IsolatedWorkspace(self.root) as workspace:
            path = Path(workspace.path)
            _write(path, "a.txt", b"dois")
            _write(path, "b.txt", b"novo")
            diff = workspace.diff()
            self.assertEqual(diff.changed_paths, ("a.txt", "b.txt"))
            self.assertFalse(diff.incomplete)
        self.assertFalse(path.exists())
        self.assertEqual((self.root / "a.txt").read_bytes(), b"um")

    def test_provider_integra_executor_e_evidencia(self):
        _write(self.root, "a.txt", b"um")
        before = snapshot_workspace(self.root)

        def runner(argv, cwd, timeout, env=None):
            _write(Path(cwd), "a.txt", b"dois")
            _write(Path(cwd), "b.txt", b"novo")
            return subprocess.CompletedProcess(argv, 0, "ok", "")

        executor = AiderExecutor(
            runner=runner, which=lambda binary: "/bin/fake",
            changed_files=changed_files_provider(before),
            isolation=IsolationProof(True, True, "sandbox-fake-teste"),
            isolated_root=self.root)
        from lume_fabrica.executors import ExecutionRequest
        result = executor.execute(ExecutionRequest(
            task_id=1, instruction="ajustar", workdir=str(self.root),
            allow_unknown_cost=True, files=("a.txt",),
            model="ollama_chat/modelo", current_branch="dev/fabrica-local", target_branch="dev/fabrica-local"))
        # b.txt criado fora do escopo aprovado: resultado nao aceito,
        # mas a evidencia de arquivos continua completa e conhecida.
        self.assertEqual(result.status, ExecutionStatus.BLOCKED_POLICY)
        self.assertIn("b.txt", result.error)
        self.assertEqual(result.evidence.files_changed, ("a.txt", "b.txt"))
        self.assertTrue(result.evidence.files_changed_known)
        # apply_workspace_diff sobre evidência qualquer (ex.: mock).
        evidence = ExecutionEvidence(
            executor="mock", command=("mock",), exit_code=0,
            stdout_tail="", stderr_tail="", started_at="t",
            finished_at="t", duration_ms=0, timed_out=False,
            cost_usd=0.0, cost_source="zero")
        applied = apply_workspace_diff(
            evidence, diff_snapshots(before, snapshot_workspace(self.root)))
        self.assertEqual(applied.files_changed, ("a.txt", "b.txt"))
        self.assertTrue(applied.files_changed_known)
        # Diff incompleto (sensível presente) => known=False, sem fingir.
        _write(self.root, ".env", b"CHAVE=" + b"F" * 10)
        with_sensitive = snapshot_workspace(self.root)
        applied = apply_workspace_diff(
            evidence, diff_snapshots(with_sensitive,
                                     snapshot_workspace(self.root)))
        self.assertFalse(applied.files_changed_known)
        with self.assertRaises(ValueError):
            changed_files_provider(with_sensitive)(str(self.root))

    def test_validacao_e_arquivo_especial(self):
        with self.assertRaises(ValueError):
            WorkspaceLimits(max_files=True)
        with self.assertRaises(ValueError):
            WorkspaceLimits(max_file_bytes=0)
        with self.assertRaises(ValueError):
            WorkspaceLimits(extra_ignore_dirs=("a/b",))
        with self.assertRaises(ValueError):
            snapshot_workspace(self.root / "inexistente")
        arquivo = _write(self.root, "a.txt", b"x")
        with self.assertRaises(ValueError):
            snapshot_workspace(arquivo)
        with self.assertRaises(ValueError):
            diff_snapshots(snapshot_workspace(self.root), "nao-e-snapshot")
        os.mkfifo(self.root / "cano")
        snap = snapshot_workspace(self.root)
        fifo = next(e for e in snap.entries if e.path == "cano")
        self.assertEqual((fifo.kind, fifo.note), ("other", "special-not-read"))


if __name__ == "__main__":
    unittest.main()
