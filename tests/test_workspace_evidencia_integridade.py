"""Integridade da evidência de workspace (sonda 2026-12-30 23:44).

Cobre: área ignorada invisível, modo/setuid, hardlink p/ fora,
manifesto duplicado/inconsistente, diff forjado com escape, limites
divergentes no provider, rollback de cópia parcial e TOCTOU de
symlink (destino e subpasta).  Só valores fictícios/diretórios temp.
"""
import os
import stat
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import lume_fabrica.workspace_evidence as we  # noqa: E402
from lume_fabrica.executors import ExecutionEvidence  # noqa: E402
from lume_fabrica.workspace_evidence import (  # noqa: E402
    WorkspaceChange, WorkspaceDiff, WorkspaceLimits, apply_workspace_diff,
    changed_files_provider, diff_snapshots, prepare_isolated_copy,
    snapshot_workspace)


def _write(root: Path, relative: str, content: bytes) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return path


class WorkspaceIntegridadeTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "projeto"
        self.root.mkdir()

    def tearDown(self):
        self._tmp.cleanup()

    def test_ignorado_mudou_diff_incompleto_nao_vazio_completo(self):
        _write(self.root, "a.txt", b"um")
        _write(self.root, ".git/hooks/pre-commit", b"antes")
        _write(self.root, "build/out.bin", b"antes")
        before = snapshot_workspace(self.root)
        self.assertFalse(before.complete)
        _write(self.root, ".git/hooks/pre-commit", b"depois!")
        _write(self.root, "build/out.bin", b"depois!")
        diff = diff_snapshots(before, snapshot_workspace(self.root))
        self.assertEqual(diff.changed_paths, ())
        self.assertTrue(diff.incomplete)
        with self.assertRaises(ValueError):
            changed_files_provider(before)(str(self.root))

    def test_modo_setuid_e_permissao_contam_modificado(self):
        script = _write(self.root, "sub/run.sh", b"#!/bin/sh\n")
        script.chmod(0o755)
        plain = _write(self.root, "nota.txt", b"x")
        plain.chmod(0o600)
        before = snapshot_workspace(self.root)
        script.chmod(0o4755)
        plain.chmod(0o644)
        (self.root / "sub").chmod(0o777)
        diff = diff_snapshots(before, snapshot_workspace(self.root))
        self.assertEqual([c.path for c in diff.modified],
                         ["nota.txt", "sub", "sub/run.sh"])
        self.assertFalse(diff.incomplete)

    def test_hardlink_externo_nao_lido_nem_copiado(self):
        outside = _write(Path(self._tmp.name), "fora/.env",
                         b"CHAVE=" + b"F" * 20)
        os.link(outside, self.root / "notas.txt")
        snap = snapshot_workspace(self.root)
        entry = snap.entries[0]
        self.assertIsNone(entry.sha256)
        self.assertEqual(entry.note, "hardlink-not-read")
        self.assertFalse(snap.complete)
        dest = Path(self._tmp.name) / "copia"
        with self.assertRaises(ValueError):
            prepare_isolated_copy(self.root, dest)
        self.assertFalse(dest.exists())

    def test_manifesto_duplicado_e_path_id_trocado_recusados(self):
        _write(self.root, "a.txt", b"um")
        genuine = snapshot_workspace(self.root)
        _write(self.root, "a.txt", b"dois!!")
        after = snapshot_workspace(self.root)
        forged_entry = replace(genuine.entries[0],
                               sha256=after.entries[0].sha256,
                               size=after.entries[0].size)
        duplicate = replace(genuine,
                            entries=(genuine.entries[0], forged_entry))
        with self.assertRaises(ValueError):
            diff_snapshots(duplicate, after)
        swapped = replace(genuine, entries=(replace(
            genuine.entries[0], path="inocente.txt",
            relative_path="inocente.txt"),))
        with self.assertRaises(ValueError):
            diff_snapshots(swapped, genuine)
        sensitive_with_hash = replace(genuine, entries=(replace(
            genuine.entries[0], sensitive=True),))
        with self.assertRaises(ValueError):
            diff_snapshots(sensitive_with_hash, genuine)

    def test_diff_forjado_com_escape_recusado(self):
        evidence = ExecutionEvidence(
            executor="mock", command=("mock",), exit_code=0,
            stdout_tail="", stderr_tail="", started_at="t",
            finished_at="t", duration_ms=0, timed_out=False,
            cost_usd=0.0, cost_source="zero")
        for bad_path in ("/etc/passwd", "../fora.txt", "a/../../fora.txt"):
            fake = WorkspaceDiff(
                created=(WorkspaceChange(bad_path, "file", None, 1,
                                         None, "0" * 64),),
                modified=(), removed=(), unverified=(),
                unchanged_count=0, incomplete=False)
            with self.assertRaises(ValueError):
                apply_workspace_diff(evidence, fake)

    def test_provider_reusa_limites_do_snapshot_inicial(self):
        _write(self.root, "gerado/x.txt", b"x")
        _write(self.root, "a.txt", b"um")
        before = snapshot_workspace(
            self.root, WorkspaceLimits(extra_ignore_dirs=("gerado",)))
        # Limites reusados: nada de "gerado/x.txt criado" falso; o
        # diff é incompleto pela área ignorada, então levanta.
        with self.assertRaises(ValueError) as caught:
            changed_files_provider(before)(str(self.root))
        self.assertIn("incompleto", str(caught.exception))
        diff = diff_snapshots(before, snapshot_workspace(
            self.root, WorkspaceLimits(extra_ignore_dirs=("gerado",))))
        self.assertEqual(diff.created, ())

    def test_limites_diferentes_entre_lados_incompleto(self):
        _write(self.root, "a.txt", b"um")
        before = snapshot_workspace(self.root)
        after = snapshot_workspace(
            self.root, WorkspaceLimits(extra_ignore_dirs=("gerado",)))
        self.assertTrue(diff_snapshots(before, after).incomplete)

    def test_copia_divergente_rollback_e_retry(self):
        _write(self.root, "a.txt", b"aaa")
        _write(self.root, "b.txt", b"bbb")
        dest = Path(self._tmp.name) / "copia"
        real_snapshot = we.snapshot_workspace

        def snapshot_then_mutate(*args, **kwargs):
            snap = real_snapshot(*args, **kwargs)
            if Path(args[0]) == self.root:
                _write(self.root, "b.txt", b"ZZZ")
            return snap

        with mock.patch.object(we, "snapshot_workspace",
                               snapshot_then_mutate):
            with self.assertRaises(ValueError):
                prepare_isolated_copy(self.root, dest)
        self.assertFalse(dest.exists())  # sem parcial p/ bloquear retry
        copy = prepare_isolated_copy(self.root, dest)
        self.assertTrue(copy.verified)
        self.assertEqual((dest / "b.txt").read_bytes(), b"ZZZ")

    def test_copia_falha_destino_preexistente_volta_vazio(self):
        _write(self.root, "a.txt", b"aaa")
        _write(self.root, "b.txt", b"bbb")
        dest = Path(self._tmp.name) / "copia"
        dest.mkdir()
        real_snapshot = we.snapshot_workspace

        def snapshot_then_mutate(*args, **kwargs):
            snap = real_snapshot(*args, **kwargs)
            if Path(args[0]) == self.root:
                _write(self.root, "b.txt", b"ZZZ")
            return snap

        with mock.patch.object(we, "snapshot_workspace",
                               snapshot_then_mutate):
            with self.assertRaises(ValueError):
                prepare_isolated_copy(self.root, dest)
        self.assertTrue(dest.is_dir())
        self.assertEqual(list(dest.iterdir()), [])

    def test_destino_vira_symlink_durante_snapshot_recusado(self):
        _write(self.root, "a.txt", b"um")
        victim = Path(self._tmp.name) / "vitima"
        victim.mkdir()
        dest = Path(self._tmp.name) / "copia"
        dest.mkdir()
        real_snapshot = we.snapshot_workspace

        def snapshot_then_swap(*args, **kwargs):
            snap = real_snapshot(*args, **kwargs)
            if Path(args[0]) == self.root and not dest.is_symlink():
                dest.rmdir()
                os.symlink(victim, dest)
            return snap

        with mock.patch.object(we, "snapshot_workspace",
                               snapshot_then_swap):
            with self.assertRaises(ValueError):
                prepare_isolated_copy(self.root, dest)
        self.assertEqual(list(victim.iterdir()), [])

    def test_subpasta_vira_symlink_no_meio_nao_le_fora(self):
        _write(self.root, "sub/dentro.txt", b"dentro")
        outside = Path(self._tmp.name) / "fora"
        outside.mkdir()
        _write(outside, "segredo.txt", b"fora-segredo")
        real_scandir = os.scandir
        calls = {"count": 0, "swapped": False}

        def scandir_then_swap(path="."):
            calls["count"] += 1
            if calls["count"] == 2 and not calls["swapped"]:
                calls["swapped"] = True
                (self.root / "sub").rename(self.root / "sub-real")
                os.symlink(outside, self.root / "sub")
            return real_scandir(path)

        with mock.patch.object(we.os, "scandir", scandir_then_swap):
            snap = snapshot_workspace(self.root)
        paths = [e.path for e in snap.entries]
        self.assertIn("sub/dentro.txt", paths)
        self.assertNotIn("sub/segredo.txt", paths)
        self.assertEqual(snap.error_count, 0)

    def test_symlink_identico_inalterado_e_copia_conta_ignorados(self):
        _write(self.root, "a.txt", b"um")
        _write(self.root, ".git/config", b"x")
        _write(self.root, ".env", b"CHAVE=" + b"F" * 10)
        os.symlink(self.root / "a.txt", self.root / "atalho")
        before = snapshot_workspace(self.root)
        self.assertFalse(before.complete)  # sensível + ignorado
        diff = diff_snapshots(before, snapshot_workspace(self.root))
        # Só o sensível é não verificado; symlink idêntico é inalterado.
        self.assertEqual([c.path for c in diff.unverified], [".env"])
        self.assertIn("atalho", [e.path for e in before.entries])
        dest = Path(self._tmp.name) / "copia"
        copy = prepare_isolated_copy(self.root, dest)
        self.assertTrue(copy.verified)
        self.assertEqual(copy.excluded, (".env", "atalho"))
        self.assertEqual(copy.ignored_count, 1)
        self.assertFalse((dest / ".git").exists())

    def test_copia_preserva_modo_e_recusa_setuid_sem_destino(self):
        readonly = _write(self.root, "sub/leitura.txt", b"x")
        readonly.chmod(0o444)
        (self.root / "sub").chmod(0o750)
        dest = Path(self._tmp.name) / "copia"
        copy = prepare_isolated_copy(self.root, dest)
        self.assertTrue(copy.verified)
        self.assertEqual(stat.S_IMODE((dest / "sub/leitura.txt")
                                     .stat().st_mode), 0o444)
        self.assertEqual(stat.S_IMODE((dest / "sub").stat().st_mode),
                         0o750)
        script = _write(self.root, "run.sh", b"#!/bin/sh\n")
        script.chmod(0o4755)
        dest2 = Path(self._tmp.name) / "copia2"
        with self.assertRaises(ValueError):
            prepare_isolated_copy(self.root, dest2)
        self.assertFalse(dest2.exists())


if __name__ == "__main__":
    unittest.main()
