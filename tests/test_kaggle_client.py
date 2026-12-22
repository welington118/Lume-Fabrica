import io
import json
import ssl
import unittest
import urllib.error
import urllib.request
from unittest import mock

import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parents[1]/"src"))
from lume_fabrica import kaggle_client
from lume_fabrica.kaggle_client import (
    KaggleAuthError,
    KaggleClient,
    KaggleError,
    KaggleOfflineError,
    KaggleRateLimitError,
)

FAKE = "token-falso-de-teste"


def transport_returning(status, payload):
    calls = []

    def transport(method, url, headers, timeout):
        calls.append((method, url, headers))
        body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        return status, body

    return transport, calls


class KaggleClientTest(unittest.TestCase):
    def client(self, transport, **kw):
        kw.setdefault("jitter", lambda backoff: 0)
        return KaggleClient(token=FAKE, transport=transport, sleep=lambda s: None, **kw)

    def test_sem_token_erro_claro_sem_rede(self):
        transport, calls = transport_returning(200, [])
        with self.assertRaises(KaggleAuthError):
            KaggleClient(token="", transport=transport).list_kernels()
        self.assertEqual(calls, [])

    def test_list_kernels_url_e_bearer(self):
        transport, calls = transport_returning(200, [{"ref": "u/k"}])
        result = self.client(transport).list_kernels(search="multiia")
        self.assertEqual(result, [{"ref": "u/k"}])
        method, url, headers = calls[0]
        self.assertEqual(method, "GET")
        self.assertIn("/api/v1/kernels/list?", url)
        self.assertIn("group=profile", url)
        self.assertEqual(headers["Authorization"], f"Bearer {FAKE}")

    def test_token_nunca_no_repr_nem_erro(self):
        transport, _ = transport_returning(401, {})
        client = self.client(transport)
        self.assertNotIn(FAKE, repr(client))
        with self.assertRaises(KaggleAuthError) as ctx:
            client.list_kernels()
        self.assertNotIn(FAKE, str(ctx.exception))

    def test_rate_limit_para_sem_retry(self):
        transport, calls = transport_returning(429, {})
        with self.assertRaises(KaggleRateLimitError):
            self.client(transport).list_datasets()
        self.assertEqual(len(calls), 1)

    def test_5xx_retry_limitado_depois_sucesso(self):
        responses = [(503, b""), (200, json.dumps([]).encode())]
        calls = []

        def transport(method, url, headers, timeout):
            calls.append(url)
            return responses.pop(0)

        self.assertEqual(self.client(transport).list_kernels(), [])
        self.assertEqual(len(calls), 2)

    def test_offline_retry_limitado_e_erro(self):
        calls = []

        def transport(method, url, headers, timeout):
            calls.append(url)
            raise urllib.error.URLError("sem rede")

        with self.assertRaises(KaggleOfflineError):
            self.client(transport, max_retries=2).list_kernels()
        self.assertEqual(len(calls), 3)

    def test_json_invalido_e_tipo_errado(self):
        transport, _ = transport_returning(200, b"<html>")
        with self.assertRaises(KaggleError):
            self.client(transport).list_kernels()
        transport, _ = transport_returning(200, {"nao": "lista"})
        with self.assertRaises(KaggleError):
            self.client(transport).list_datasets()


class KaggleClientHardeningTest(unittest.TestCase):
    """Auditoria 2026-12-21: token, 429, retry, redirect, limites."""

    def client(self, transport, sleeps=None, **kw):
        kw.setdefault("jitter", lambda backoff: 0)
        return KaggleClient(
            token=FAKE,
            transport=transport,
            sleep=(sleeps.append if sleeps is not None else lambda s: None),
            **kw,
        )

    def test_token_whitespace_externo_removido_interno_recusado(self):
        transport, calls = transport_returning(200, [])
        KaggleClient(
            token=f"  {FAKE}\n", transport=transport, sleep=lambda s: None
        ).list_kernels()
        self.assertEqual(calls[0][2]["Authorization"], f"Bearer {FAKE}")
        for bad in ("a b", "a\r\nX-Evil: 1", "a\tb"):
            with self.assertRaises(KaggleAuthError) as ctx:
                KaggleClient(token=bad, transport=transport)
            self.assertNotIn(bad, str(ctx.exception))
        # Só whitespace = ausente: erro claro, zero rede.
        transport, calls = transport_returning(200, [])
        with self.assertRaises(KaggleAuthError):
            KaggleClient(token="   ", transport=transport).list_kernels()
        self.assertEqual(calls, [])

    def test_token_fora_de_vars_e_repr(self):
        client = self.client(transport_returning(200, [])[0])
        with self.assertRaises(TypeError):
            vars(client)
        self.assertNotIn(FAKE, repr(client))

    def test_timeout_e_max_retries_com_teto(self):
        transport, _ = transport_returning(200, [])
        for bad_timeout in (0, -1, 121, None, True):
            with self.assertRaises((TypeError, ValueError)):
                self.client(transport, timeout=bad_timeout)
        # max_retries gigante é limitado a 5: offline = 1 + 5 chamadas.
        calls = []

        def offline(method, url, headers, timeout):
            calls.append(url)
            raise urllib.error.URLError("sem rede")

        with self.assertRaises(KaggleOfflineError):
            self.client(offline, max_retries=1000).list_kernels()
        self.assertEqual(len(calls), 6)

    def test_429_retry_after_exposto_sem_retry(self):
        calls = []

        def transport(method, url, headers, timeout):
            calls.append(url)
            return 429, b"", {"Retry-After": "120"}

        with self.assertRaises(KaggleRateLimitError) as ctx:
            self.client(transport).list_kernels()
        self.assertEqual(ctx.exception.retry_after, 120)
        self.assertEqual(len(calls), 1)

    def test_429_via_httperror_do_transporte_nao_retenta(self):
        calls = []

        def transport(method, url, headers, timeout):
            calls.append(url)
            raise urllib.error.HTTPError(url, 429, "rate", {"Retry-After": "60"}, io.BytesIO(b""))

        with self.assertRaises(KaggleRateLimitError) as ctx:
            self.client(transport).list_kernels()
        self.assertEqual(ctx.exception.retry_after, 60)
        self.assertEqual(len(calls), 1)

    def test_5xx_respeita_retry_after_e_para_se_muito_longo(self):
        responses = [(503, b"", {"retry-after": "3"}), (200, b"[]", {})]
        sleeps = []
        result = self.client(
            lambda m, u, h, t: responses.pop(0), sleeps=sleeps
        ).list_kernels()
        self.assertEqual(result, [])
        self.assertEqual(sleeps, [3])

        calls = []

        def transport(method, url, headers, timeout):
            calls.append(url)
            return 503, b"", {"Retry-After": "999"}

        with self.assertRaises(KaggleError) as ctx:
            self.client(transport).list_kernels()
        self.assertEqual(ctx.exception.retry_after, 999)
        self.assertEqual(len(calls), 1)

    def test_certificado_tls_invalido_sem_retry(self):
        calls = []

        def transport(method, url, headers, timeout):
            calls.append(url)
            raise ssl.SSLCertVerificationError("certificado inválido")

        with self.assertRaises(KaggleError):
            self.client(transport).list_kernels()
        self.assertEqual(len(calls), 1)

    def test_corpo_gigante_abortado_sem_retry(self):
        transport, calls = transport_returning(200, b"x" * 100)
        with mock.patch.object(kaggle_client, "MAX_BODY_BYTES", 10):
            with self.assertRaises(KaggleError):
                self.client(transport).list_kernels()
            with self.assertRaises(KaggleError):
                kaggle_client._read_limited(io.BytesIO(b"x" * 100))
        self.assertEqual(len(calls), 1)

    def test_redirect_so_mesma_origem_https(self):
        handler = kaggle_client._SameOriginRedirectHandler()
        req = urllib.request.Request(
            "https://www.kaggle.com/api/v1/kernels/list",
            headers={"Authorization": f"Bearer {FAKE}"},
        )
        ok = handler.redirect_request(
            req, io.BytesIO(b""), 302, "Found", {},
            "https://www.kaggle.com/api/v1/kernels/list/",
        )
        self.assertEqual(ok.headers["Authorization"], f"Bearer {FAKE}")
        for evil in (
            "https://evil.example/steal",
            "http://www.kaggle.com/api/v1/kernels/list",  # downgrade
            "https://user@www.kaggle.com/api/v1/kernels/list",
            "https://www.kaggle.com:8443/api/v1/kernels/list",
            "https://www.kaggle.com.evil.example/",
            "https://www.kaggle.com:bad/api/v1/kernels/list",
            "https://www.kaggle.com:99999/api/v1/kernels/list",
        ):
            with self.assertRaises(urllib.error.HTTPError):
                handler.redirect_request(req, io.BytesIO(b""), 302, "Found", {}, evil)

    def test_transporte_nao_muta_authorization_do_retry(self):
        seen = []
        responses = [(503, b""), (200, b"[]")]

        def transport(method, url, headers, timeout):
            seen.append(headers.get("Authorization"))
            headers.clear()  # transporte hostil/bugado
            return responses.pop(0)

        self.assertEqual(self.client(transport).list_kernels(), [])
        self.assertEqual(seen, [f"Bearer {FAKE}", f"Bearer {FAKE}"])

    def test_page_size_limitado_e_search_validado(self):
        transport, calls = transport_returning(200, [])
        self.client(transport).list_kernels(page_size=10000)
        self.assertIn("pageSize=100", calls[0][1])
        self.client(transport).list_datasets(page_size=0)
        self.assertIn("pageSize=1", calls[1][1])
        with self.assertRaises(ValueError):
            self.client(transport).list_kernels(search="x" * 201)
        self.assertEqual(len(calls), 2)  # search inválido: zero rede


if __name__ == "__main__":
    unittest.main()
