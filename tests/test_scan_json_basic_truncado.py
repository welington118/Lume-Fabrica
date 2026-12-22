"""Sonda pré-correção: segredo com chave entre aspas (JSON/dict) e
Authorization Basic escapavam de scan e redação; arquivo > teto de
varredura era 'limpo' silencioso mesmo com segredo além do teto.
Só valores fictícios."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import (  # noqa: E402
    MAX_SCAN_BYTES, redact_text, scan_path_for_secrets, scan_text_for_secrets)

FAKE = "ficticio123456789"


class ScanJsonBasicTruncadoTest(unittest.TestCase):
    def test_chave_entre_aspas_detectada_e_redigida(self):
        for text in (f'{{"api_key": "{FAKE}"}}', f"{{'password': '{FAKE}'}}",
                     f'"token" = "{FAKE}"'):
            self.assertIn("generic-secret-assignment",
                          scan_text_for_secrets(text), text)
            self.assertNotIn(FAKE, redact_text(text), text)

    def test_placeholder_json_nao_e_achado(self):
        self.assertNotIn("generic-secret-assignment",
                         scan_text_for_secrets('{"api_key": "${API_KEY}"}'))

    def test_basic_auth_detectado_e_redigido(self):
        fake = "dXNl" + "cjpmake123456"
        text = f"Authorization: Basic {fake}"
        self.assertIn("basic-auth", scan_text_for_secrets(text))
        self.assertNotIn(fake, redact_text(text))

    def test_arquivo_acima_do_teto_nao_e_limpo_silencioso(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "big.txt").write_bytes(
                b"x" * (MAX_SCAN_BYTES + 10)
                + f'\napi_key="{FAKE}"\n'.encode())
            kinds = [f["kind"] for f in scan_path_for_secrets(root)]
            self.assertIn("scan-truncated-file", kinds)

    def test_arquivo_ilegivel_vira_scan_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.txt").write_text("ok")
            real_open = Path.open

            def boom(self, *a, **kw):
                if self.name == "a.txt":
                    raise OSError("ficticio")
                return real_open(self, *a, **kw)

            with mock.patch.object(Path, "open", boom):
                kinds = [f["kind"] for f in scan_path_for_secrets(root)]
            self.assertIn("scan-error", kinds)


if __name__ == "__main__":
    unittest.main()
