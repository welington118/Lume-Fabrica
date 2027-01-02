"""Banco invalido/corrompido: erro limpo rc=2, sem traceback."""
import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from lume_fabrica.cli import main
from lume_fabrica.store import Store


class CliBancoInvalidoTest(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_db_e_diretorio(self):
        with tempfile.TemporaryDirectory() as d:
            rc, _, err = self._run(["--db", d, "init"])
            self.assertEqual(rc, 2)
            self.assertIn("Banco inacessível", json.loads(err)["error"])

    def test_db_corrompido(self):
        with tempfile.TemporaryDirectory() as d:
            bad = Path(d) / "bad.db"
            bad.write_text("lixo nao sqlite", encoding="utf-8")
            rc, _, err = self._run(["--db", str(bad), "status"])
            self.assertEqual(rc, 2)
            self.assertIn("Banco inacessível", json.loads(err)["error"])
            self.assertNotIn("Traceback", err)

    def test_store_invalido_nao_vaza_conexao(self):
        with tempfile.TemporaryDirectory() as d:
            bad = Path(d) / "bad.db"
            bad.write_text("lixo", encoding="utf-8")
            with self.assertRaises(sqlite3.Error):
                Store(bad)
            # arquivo continua removivel/reescrevivel apos a falha
            bad.write_text("ok", encoding="utf-8")
            self.assertEqual(bad.read_text(encoding="utf-8"), "ok")

    def test_db_valido_continua(self):
        with tempfile.TemporaryDirectory() as d:
            rc, out, _ = self._run(["--db", str(Path(d) / "ok.db"), "init"])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out)["initialized"])


if __name__ == "__main__":
    unittest.main()
