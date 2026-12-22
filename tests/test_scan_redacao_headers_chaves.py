"""Sonda pré-correção (2026-12-22 01:47): Cookie de sessão,
Authorization Token, aws_secret_access_key, passphrase, chave sk- e
corpo de chave privada escapavam de scan e/ou redação. Só fictícios,
montados por concatenação p/ o auto-audit não marcar este arquivo."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import redact_text, scan_text_for_secrets  # noqa: E402

FAKE = "ficticio1234567890abcdef"


class ScanRedacaoHeadersChavesTest(unittest.TestCase):
    def test_cookie_sessao_detectado_e_redigido(self):
        text = "Cookie" + f": session={FAKE}; tema=claro"
        self.assertIn("session-cookie", scan_text_for_secrets(text))
        self.assertNotIn(FAKE, redact_text(text))

    def test_cookie_preferencia_nao_e_achado(self):
        text = "Cookie" + ": tema=claro; idioma=pt-BR"
        self.assertNotIn("session-cookie", scan_text_for_secrets(text))
        self.assertEqual(redact_text(text), text)

    def test_authorization_token_detectado_e_redigido(self):
        for scheme in ("Token", "ApiKey"):
            text = f"Authorization: {scheme} {FAKE}"
            self.assertIn("authorization-token",
                          scan_text_for_secrets(text), text)
            self.assertNotIn(FAKE, redact_text(text), text)

    def test_aws_secret_e_passphrase_detectados_e_redigidos(self):
        for text in (f"aws_secret_access_key = {FAKE}{FAKE}",
                     f"passphrase: {FAKE}",
                     f"session_token={FAKE}"):
            self.assertIn("generic-secret-assignment",
                          scan_text_for_secrets(text), text)
            self.assertNotIn(FAKE, redact_text(text), text)

    def test_chave_ai_detectada_e_redigida(self):
        for prefix in ("sk-" + "proj-", "sk-" + "ant-api03-"):
            text = f"chave {prefix}{FAKE}{FAKE}"
            self.assertIn("ai-api-key", scan_text_for_secrets(text), text)
            self.assertNotIn(FAKE, redact_text(text), text)

    def test_corpo_chave_privada_redigido(self):
        body = "FICTICIOBASE64SEGREDO123456"
        begin = "-----BEGIN " + "PRIVATE KEY-----"
        end = "-----END " + "PRIVATE KEY-----"
        for text in (f"{begin}\n{body}\n{end}\ndepois ok",
                     f"{begin}\n{body}\n\ndepois ok"):
            redacted = redact_text(text)
            self.assertNotIn(body, redacted, text)
            self.assertIn("depois ok", redacted, text)


if __name__ == "__main__":
    unittest.main()
