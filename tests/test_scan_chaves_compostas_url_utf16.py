"""Sonda pré-correção (2026-12-31): chave prefixada (GITHUB_TOKEN),
secret_key, credencial em URL, valor com espaços/aspas escapadas,
ofuscação simples, UTF-16/32 e nomes sensíveis escapavam de scan
e/ou redact. Só valores fictícios, montados por concatenação p/ o
auto-audit não marcar este arquivo."""
import base64
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import (  # noqa: E402
    redact_text, scan_path_for_secrets, scan_text_for_secrets)

FAKE = "Ficticio" + "Segredo123456"


class ScanChavesCompostasUrlUtf16Test(unittest.TestCase):
    def assertDetectaERedige(self, text):
        self.assertTrue(scan_text_for_secrets(text), text)
        self.assertNotIn(FAKE, redact_text(text), text)

    def test_chaves_prefixadas_e_novas(self):
        for text in ("GITHUB_" + f"TOKEN={FAKE}", "DB_" + f"PASSWORD={FAKE}",
                     "SECRET_" + f"KEY={FAKE}", "encryption_" + f"key: {FAKE}",
                     "//registry.example/:_auth" + f"Token={FAKE}",
                     "Account" + f"Key={FAKE};EndpointSuffix=core"):
            self.assertDetectaERedige(text)

    def test_sem_falso_positivo_legitimo(self):
        for text in ("public_" + f"key: {FAKE}", "token" + "_type: bearer",
                     "pass" + "word_policy: rigorosa",
                     'api_' + 'key = "${API_KEY}"',
                     "https" + "://host.example/caminho?ok=1"):
            self.assertEqual(scan_text_for_secrets(text), [], text)

    def test_url_query_e_bearer(self):
        for text in ("https" + f"://usuario:{FAKE}@host.example/x",
                     "redis" + f"://:{FAKE}@host.example:6379/0",
                     "https" + f"://h.example/x?ke" + f"y={FAKE}",
                     "https" + f"://h.example/x?si" + f"g={FAKE}",
                     "Bearer " + "abc+" + "def/" + FAKE + "="):
            self.assertDetectaERedige(text)

    def test_valores_e_formatos(self):
        for text in ('pass' + f'word: "minha senha {FAKE}"',
                     '{"pass' + f'word": "fic\\"{FAKE}"}}',
                     "pass" + f"word: |\n  {FAKE}\n",
                     f"<pass" + f"word>{FAKE}</pass" + "word>",
                     f"machine h.example login u pass" + f"word {FAKE}",
                     "curl" + f" -u usuar" + f"io:{FAKE} https://h.example",
                     "-----begin " + f"private key-----\n{FAKE}\n"
                     "-----end private key-----"):
            self.assertDetectaERedige(text)

    def test_ofuscacao_simples(self):
        for text in ('{"api\\u005f' + f'key": "{FAKE}"}}',
                     "api_" + f"key%3D{FAKE}",
                     "api\u200b_" + f"key={FAKE}",
                     base64.b64encode(
                         ("api_" + f"key={FAKE}").encode()).decode()):
            self.assertDetectaERedige(text)

    def test_path_utf16_nomes_ignorados_e_links(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "utf16.txt").write_bytes(
                ("api_" + f"key={FAKE}\n").encode("utf-16"))
            (root / "utf32.txt").write_bytes(
                ("api_" + f"key={FAKE}\n").encode("utf-32"))
            for name in ("id_rsa", ".npmrc", "secrets.yaml", "kubeconfig"):
                (root / name).write_bytes(b"\x00binario")
            (root / "id_rsa.pub").write_text("ssh-ed25519 AAAA ficticio")
            (root / "build").mkdir()
            (root / "build" / ".env").write_text("X=1")
            (root / ".git").mkdir()
            (root / ".git" / "config").write_text(
                "url=https" + f"://u:{FAKE}@h.example/r")
            (root / "quebrado.txt").symlink_to(root / "nao-existe.txt")
            sensivel = root / "real.jks"
            sensivel.write_bytes(b"\x00bin")
            (root / "atalho.txt").symlink_to(sensivel)
            os.mkfifo(root / "canal.txt")
            by_path = {}
            for finding in scan_path_for_secrets(root):
                self.assertNotIn(FAKE, str(finding))
                by_path.setdefault(finding["path"], []).append(finding["kind"])
            self.assertIn("generic-secret-assignment", by_path["utf16.txt"])
            self.assertIn("generic-secret-assignment", by_path["utf32.txt"])
            for name in ("id_rsa", ".npmrc", "secrets.yaml", "kubeconfig",
                         "build/.env", "atalho.txt"):
                self.assertIn("sensitive-file", by_path[name], name)
            self.assertNotIn("id_rsa.pub", by_path)
            self.assertIn("url-credential", by_path[".git/config"])
            self.assertIn("scan-error", by_path["quebrado.txt"])
            self.assertIn("scan-error", by_path["canal.txt"])


if __name__ == "__main__":
    unittest.main()
