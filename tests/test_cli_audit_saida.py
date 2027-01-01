"""Saida impressa de cli audit / analyze_project_path (sonda
prova-cli-audit.py, 2026-12-31). Antes: loop de symlink derrubava a
CLI com traceback vazando caminho em stderr e sem JSON; erro de
argparse ecoava argumento cru; nome UTF-8 invalido gerava stdout JSON
invalido; extensoes cortadas em 20 sem flag; raiz nao-diretorio com
findings [] escondendo scan-error; audit criava banco dentro do alvo
e dependia de banco valido; caminho vazio auditava o cwd rc=0;
symlink quebrado/pasta ignorada silenciosos na analise.
So segredos ficticios, sem rede.
"""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

from lume_fabrica.cli import main
from lume_fabrica.orchestrator import analyze_project_path
from lume_fabrica.security import scan_path_for_secrets

FAKE = "SEGREDO" + "FICTICIO123456"
SECRET_LINE = "api_" + "key = \"" + "Z" * 24 + "\"\n"
SRC = str(Path(__file__).parents[1] / "src")


class CliAuditSaidaTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = str(self.root / "fabrica.db")

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = main(["--db", self.db, *argv])
        return rc, out.getvalue(), err.getvalue()

    def run_subprocess(self, argv, cwd=None):
        env = {**os.environ, "PYTHONPATH": SRC}
        return subprocess.run(
            [sys.executable, "-m", "lume_fabrica", *argv],
            capture_output=True, cwd=cwd, env=env)

    def test_loop_symlink_json_sem_traceback_sem_vazamento(self):
        loop = self.root / f"api_key={FAKE}"
        loop.mkdir()
        (loop / "a").symlink_to("b")
        (loop / "b").symlink_to("a")
        r = self.run_subprocess(["--db", self.db, "audit", str(loop)])
        self.assertEqual(r.returncode, 1)
        self.assertNotIn(b"Traceback", r.stderr)
        self.assertNotIn(FAKE.encode(), r.stderr)
        self.assertNotIn(FAKE.encode(), r.stdout)
        out = json.loads(r.stdout)
        self.assertGreaterEqual(out["analysis"]["scan_errors"], 2)
        self.assertIn("scan-error",
                      [f["kind"] for f in out["secret_findings"]])
        # Interno tambem nao levanta.
        self.assertGreaterEqual(
            analyze_project_path(loop)["scan_errors"], 2)

    def test_erro_argparse_redige_argumento(self):
        for argv in (["--db", self.db, "audit", str(self.root),
                      "--token=" + FAKE],
                     ["--db", self.db, "api_key=" + FAKE],
                     ["--db", self.db, "approve", "api_key=" + FAKE,
                      "--by", "x"]):
            with self.subTest(argv=argv[-1][:12]):
                r = self.run_subprocess(argv)
                self.assertEqual(r.returncode, 2)
                self.assertNotIn(FAKE.encode(), r.stderr)
                self.assertIn(b"[REDACTED]", r.stderr)

    def test_nome_utf8_invalido_stdout_json_valido(self):
        bad = self.root / "badutf8"
        bad.mkdir()
        with open(os.path.join(os.fsencode(bad), b"bad\xff.txt"),
                  "wb") as fh:
            fh.write(SECRET_LINE.encode())
        r = self.run_subprocess(["--db", self.db, "audit", str(bad)])
        self.assertEqual(r.returncode, 1)
        self.assertNotIn(b"\xff", r.stdout)
        out = json.loads(r.stdout)  # bytes: exige UTF-8 valido
        self.assertIn("�", out["secret_findings"][0]["path"])

    def test_extensoes_corte_explicito(self):
        ext = self.root / "ext"
        ext.mkdir()
        for i in range(25):
            (ext / f"f{i}.ext{i}").write_text("ok", encoding="utf-8")
        analysis = analyze_project_path(ext)
        self.assertEqual(len(analysis["extensions"]), 20)
        self.assertIs(analysis["extensions_truncated"], True)
        self.assertEqual(analysis["extensions_total"], 25)
        rc, out, _ = self.run_cli("audit", str(ext))
        # Sonda complete: corte de exibicao e limitacao, nao verde
        # silencioso (antes rc=0); complete=false com motivo.
        self.assertEqual(rc, 1)
        data = json.loads(out)
        self.assertIs(data["analysis"]["extensions_truncated"], True)
        self.assertIs(data["complete"], False)
        self.assertIn("extensions-truncated",
                      data["incomplete_reasons"])

    def test_raiz_nao_diretorio_scan_error_consistente(self):
        solo = self.root / "solo.txt"
        solo.write_text(SECRET_LINE, encoding="utf-8")
        fifo = self.root / "fifo"
        os.mkfifo(fifo)
        for root in (solo, self.root / "nada", fifo):
            with self.subTest(root=root.name):
                rc, out, _ = self.run_cli("audit", str(root))
                self.assertEqual(rc, 1)
                data = json.loads(out)
                self.assertIs(data["scanned"], False)
                kinds = [f["kind"] for f in data["secret_findings"]]
                self.assertEqual(kinds, ["scan-error"])
                self.assertEqual(
                    kinds,
                    [f["kind"] for f in scan_path_for_secrets(root)])
                self.assertEqual(data["finding_count"], 1)

    def test_audit_nao_cria_banco_nem_depende_dele(self):
        target = self.root / "target"
        target.mkdir()
        (target / "a.txt").write_text("ok", encoding="utf-8")
        r = self.run_subprocess(["audit", "."], cwd=target)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse((target / ".lume-fabrica").exists())
        self.assertEqual(json.loads(r.stdout)["analysis"]["files"], 1)
        bad_db = self.root / "bad.db"
        bad_db.write_text("lixo nao sqlite", encoding="utf-8")
        rc, out, _ = self.run_cli("audit", str(target))
        self.assertEqual(rc, 0)
        # Mesmo com --db invalido apontado explicitamente.
        out_io, err_io = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out_io), \
                contextlib.redirect_stderr(err_io):
            rc = main(["--db", str(bad_db), "audit", str(target)])
        self.assertEqual(rc, 0, err_io.getvalue())
        self.assertTrue(json.loads(out_io.getvalue())["scanned"])

    def test_audit_caminho_vazio_erro_nao_audita_cwd(self):
        for value in ("", "   "):
            with self.subTest(value=repr(value)):
                rc, out, err = self.run_cli("audit", value)
                self.assertEqual(rc, 2)
                self.assertEqual(out, "")
                self.assertIn("caminho vazio", json.loads(err)["error"])

    def test_analyze_quebrado_e_ignorado_contados(self):
        g = self.root / "g"
        g.mkdir()
        (g / "broken").symlink_to("nada-dentro")
        (g / "build").mkdir()
        (g / "build" / "x.txt").write_text("ok", encoding="utf-8")
        (g / ".git").mkdir()
        (g / "ok.txt").write_text("ok", encoding="utf-8")
        analysis = analyze_project_path(g)
        self.assertEqual(analysis["files"], 1)
        self.assertGreaterEqual(analysis["scan_errors"], 1)
        # build incompleta; .git da raiz e benigno (opcao (a)).
        self.assertEqual(analysis["ignored_entries"], 1)
        self.assertEqual(analysis["benign_ignored_entries"], 1)

    def test_analyze_forma_consistente_raiz_ausente_e_fifo(self):
        missing = analyze_project_path(self.root / "nada")
        self.assertIs(missing["exists"], False)
        self.assertEqual(missing["scan_errors"], 1)
        self.assertEqual(missing["extensions"], {})
        self.assertIs(missing["extensions_truncated"], False)
        fifo = self.root / "fifo"
        os.mkfifo(fifo)
        analysis = analyze_project_path(fifo)
        self.assertIs(analysis["exists"], True)
        self.assertEqual(analysis["files"], 0)
        self.assertEqual(analysis["scan_errors"], 1)

    def test_ansi_e_raiz_com_segredo_nao_vazam(self):
        ansi = self.root / "ansi"
        ansi.mkdir()
        (ansi / "\x1b[31mred.txt").write_text(SECRET_LINE,
                                              encoding="utf-8")
        r = self.run_subprocess(["--db", self.db, "audit", str(ansi)])
        self.assertEqual(r.returncode, 1)
        self.assertNotIn(b"\x1b", r.stdout)
        named = self.root / f"token={FAKE}"
        named.mkdir()
        (named / "a.txt").write_text("ok", encoding="utf-8")
        rc, out, _ = self.run_cli("audit", str(named))
        self.assertEqual(rc, 0)
        self.assertNotIn(FAKE, out)


if __name__ == "__main__":
    unittest.main()
