"""Sonda pré-correção (2026-12-22): scan_path_for_secrets com raiz
arquivo/inexistente voltava [] (limpo silencioso), max_files inválido
quebrava/truncava sem sentido e o path do achado vazava segredo colado
em nome de pasta — a CLI audit imprime findings crus. Só fictícios."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.orchestrator import analyze_project_path  # noqa: E402
from lume_fabrica.security import scan_path_for_secrets  # noqa: E402

FAKE = "SEGREDOFICTICIO123456"


class ScanRaizEPathTest(unittest.TestCase):
    def test_raiz_arquivo_ou_inexistente_nao_e_limpo(self):
        with tempfile.TemporaryDirectory() as tmp:
            solo = Path(tmp) / "solo.txt"
            solo.write_text("ok")
            for root in (solo, Path(tmp) / "nada"):
                findings = scan_path_for_secrets(root)
                self.assertEqual([f["kind"] for f in findings], ["scan-error"])

    def test_max_files_invalido(self):
        with tempfile.TemporaryDirectory() as tmp:
            for bad in (0, -1, True, "2", 1.5, 1_000_001):
                with self.assertRaises(ValueError):
                    scan_path_for_secrets(Path(tmp), max_files=bad)

    def test_path_do_achado_redigido(self):
        with tempfile.TemporaryDirectory() as tmp:
            pasta = Path(tmp) / f"api_key={FAKE}"
            pasta.mkdir()
            (pasta / ".env").write_text("X=1")
            findings = scan_path_for_secrets(Path(tmp))
            self.assertTrue(findings)
            self.assertFalse(any(FAKE in f["path"] for f in findings))

    def test_analise_marcador_e_extensao_redigidos(self):
        with tempfile.TemporaryDirectory() as tmp:
            pasta = Path(tmp) / f"api_key={FAKE}"
            pasta.mkdir()
            (pasta / "build.gradle").write_text("x")
            analysis = analyze_project_path(Path(tmp))
            self.assertFalse(any(FAKE in m
                                 for m in analysis["android_markers"]))
            self.assertFalse(any(FAKE in e for e in analysis["extensions"]))


if __name__ == "__main__":
    unittest.main()
