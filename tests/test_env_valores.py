"""LANG/LC_ALL/TZ herdados só com valor bem-formado (achado 7, 2026-12-22).

Locale pode apontar p/ arquivo e TZ aceita ``:arquivo``; valor
malformado é descartado na montagem e bloqueia ambiente montado por
fora antes do spawn.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

from lume_fabrica.executors import (  # noqa: E402
    _environment_reason, clean_executor_environment)

WORKDIR = "/tmp/copia-isolada"


class EnvValoresTest(unittest.TestCase):
    def test_validos_preservados(self):
        env = clean_executor_environment(WORKDIR, {
            "LANG": "pt_BR.UTF-8", "LC_ALL": "C.UTF-8",
            "TZ": "America/Sao_Paulo"})
        self.assertEqual(env["LANG"], "pt_BR.UTF-8")
        self.assertEqual(env["LC_ALL"], "C.UTF-8")
        self.assertEqual(env["TZ"], "America/Sao_Paulo")
        self.assertIsNone(_environment_reason(env, WORKDIR))

    def test_locale_caminho_descartado(self):
        for bad in ("/etc/passwd", "../locale", "pt_BR;rm", "pt BR",
                    "pt_BR.UTF-8\nX=1", "$(id)", "a" * 65):
            env = clean_executor_environment(
                WORKDIR, {"LANG": bad, "LC_ALL": bad})
            self.assertNotIn("LANG", env, bad)
            self.assertNotIn("LC_ALL", env, bad)

    def test_tz_arquivo_descartado(self):
        for bad in (":/etc/localtime", "/usr/share/zoneinfo/UTC",
                    "../UTC", "America/Sao Paulo", "UTC;id", ""):
            env = clean_executor_environment(WORKDIR, {"TZ": bad})
            self.assertNotIn("TZ", env, bad)

    def test_tz_validos(self):
        for good in ("UTC", "Etc/GMT+3", "America/Argentina/Buenos_Aires"):
            env = clean_executor_environment(WORKDIR, {"TZ": good})
            self.assertEqual(env["TZ"], good)

    def test_ambiente_externo_malformado_bloqueia(self):
        env = clean_executor_environment(WORKDIR, {})
        for name, bad in (("LANG", "/etc/passwd"),
                          ("LC_ALL", "pt BR"),
                          ("TZ", ":/etc/localtime")):
            broken = dict(env, **{name: bad})
            self.assertIsNotNone(
                _environment_reason(broken, WORKDIR), (name, bad))


if __name__ == "__main__":
    unittest.main()
