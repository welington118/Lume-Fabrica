"""Guardião do contrato de rede de saída do kaggle_client (2026-12-30).

Destino único: https://www.kaggle.com/api/v1/... — o token fictício só
viaja no header Authorization, nunca na URL, e retry/redirect nunca o
levam a outra origem. Transporte sempre simulado; nenhuma rede real.

Achados que este guardião fixa (auditoria 2026-12-30): _get_json
aceitava path com "../" (escapava de /api/v1), "?", "#" e controle; e
redirect com Location malformado (IPv6 inválido) levantava ValueError
cru em vez de recusa tipada. Ambos corrigidos na cópia descartável.

Pinos AST: BASE_URL/_ALLOWED_HOST literais exatos, TLS com
create_default_context (sem CERT_NONE/check_hostname=False), proxy de
ambiente ignorado (ProxyHandler({})), nenhum urlopen direto e um único
ponto que constrói o header Authorization. Defesa contra fiação
acidental, não contra código malicioso no processo.
"""
import ast
import io
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from lume_fabrica import kaggle_client
from lume_fabrica.kaggle_client import KaggleClient, KaggleError

SRC = Path(__file__).parents[1] / "src" / "lume_fabrica"
FAKE = "FAKE-TOKEN-0123456789abcdef-NAO-E-REAL"


def _client(responses, calls):
    def transport(method, url, headers, timeout):
        calls.append((method, url, dict(headers), timeout))
        return responses.pop(0) if len(responses) > 1 else responses[0]

    return KaggleClient(token=FAKE, transport=transport,
                        sleep=lambda s: None, jitter=lambda b: 0)


class TestDestinoEToken(unittest.TestCase):
    def test_destino_fixo_e_token_so_no_header(self):
        calls = []
        _client([(200, b"[]")], calls).list_kernels(search="a&b=c d")
        method, url, headers, timeout = calls[0]
        parsed = urllib.parse.urlsplit(url)
        self.assertEqual(method, "GET")
        self.assertEqual((parsed.scheme, parsed.hostname, parsed.path),
                         ("https", "www.kaggle.com", "/api/v1/kernels/list"))
        self.assertNotIn(FAKE, url)
        self.assertEqual(headers["Authorization"], f"Bearer {FAKE}")
        # search hostil é codificado, não vira parâmetro novo
        self.assertIn("search=a%26b%3Dc+d", url)
        self.assertGreater(timeout, 0)

    def test_path_fora_da_allowlist_zero_rede(self):
        calls = []
        client = _client([(200, b"[]")], calls)
        for bad in ("../admin", "../../etc/passwd", "/etc/passwd",
                    "//evil.example/x", "kernels/list?admin=1",
                    "kernels/list#frag", "kernels/list\r\nX: y",
                    "https://evil.example/x", "kernels//list",
                    "kernels/%2e%2e/admin", "", "kernels/list/",
                    "Kernels/List", None, 42):
            with self.assertRaises((ValueError, TypeError), msg=repr(bad)):
                client._get_json(bad)
        self.assertEqual(calls, [])

    def test_retry_mesma_url_e_3xx_sem_retry(self):
        calls = []
        _client([(503, b""), (200, b"[]")], calls).list_datasets()
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0][1], calls[1][1])
        self.assertTrue(all(c[2]["Authorization"] == f"Bearer {FAKE}"
                            for c in calls))
        calls = []
        with self.assertRaises(KaggleError) as ctx:
            _client([(302, b"")], calls).list_kernels()
        self.assertEqual(len(calls), 1)  # 3xx do transporte: sem retry
        self.assertNotIn(FAKE, str(ctx.exception))


class TestRedirectMatrizExtra(unittest.TestCase):
    def _handler_req(self):
        handler = kaggle_client._SameOriginRedirectHandler()
        req = urllib.request.Request(
            "https://www.kaggle.com/api/v1/kernels/list",
            headers={"Authorization": f"Bearer {FAKE}"})
        return handler, req

    def test_mesma_origem_variantes_ok(self):
        handler, req = self._handler_req()
        for ok in ("https://www.kaggle.com:443/api/v1/x",
                   "HTTPS://WWW.KAGGLE.COM/api/v1/x"):
            out = handler.redirect_request(req, io.BytesIO(b""), 302,
                                           "Found", {}, ok)
            self.assertEqual(out.headers["Authorization"], f"Bearer {FAKE}")

    def test_origem_estranha_e_malformada_recusa_tipada(self):
        handler, req = self._handler_req()
        for evil in ("http://www.kaggle.com/api/v1/x",    # downgrade
                     "https://evil.example/steal",        # cross-host
                     "https://www.kaggle.com./api/v1/x",   # ponto final
                     "https://[::1/x",                     # IPv6 inválido
                     "https://www.kaggle.com\\@evil.example/x",
                     "/api/v1/x",                          # relativo
                     "https://www.kaggle.com%2eevil.example/x",
                     "https://xn--www-kaggle-9we.com/x"):  # homógrafo
            with self.assertRaises(urllib.error.HTTPError, msg=evil):
                handler.redirect_request(req, io.BytesIO(b""), 302,
                                         "Found", {}, evil)


class TestPinosAst(unittest.TestCase):
    def test_constantes_tls_proxy_e_authorization_unico(self):
        tree = ast.parse((SRC / "kaggle_client.py").read_text("utf-8"))
        literals = {}
        for node in tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 \
                    and isinstance(node.targets[0], ast.Name) \
                    and isinstance(node.value, ast.Constant):
                literals[node.targets[0].id] = node.value.value
        self.assertEqual(literals.get("BASE_URL"),
                         "https://www.kaggle.com/api/v1")
        self.assertEqual(literals.get("_ALLOWED_HOST"), "www.kaggle.com")

        names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
        attrs = {n.attr for n in ast.walk(tree)
                 if isinstance(n, ast.Attribute)}
        self.assertNotIn("CERT_NONE", attrs)
        self.assertNotIn("check_hostname", attrs)
        self.assertNotIn("urlopen", attrs)
        self.assertIn("create_default_context", attrs)
        # ProxyHandler({}) — proxy do ambiente ignorado
        proxy_ok = any(
            isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and n.func.attr == "ProxyHandler"
            and len(n.args) == 1 and isinstance(n.args[0], ast.Dict)
            and not n.args[0].keys
            for n in ast.walk(tree))
        self.assertTrue(proxy_ok)
        # Um único literal "Authorization" construído no módulo
        auth_literals = [n for n in ast.walk(tree)
                         if isinstance(n, ast.Constant)
                         and n.value == "Authorization"]
        self.assertEqual(len(auth_literals), 1)
        self.assertNotIn("environ", names)  # token via os.environ.get só


if __name__ == "__main__":
    unittest.main()
