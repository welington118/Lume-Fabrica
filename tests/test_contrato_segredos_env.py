"""Guardião de leitura de segredos/env (contrato medido 2026-12-30).

Inventário AST de src/lume_fabrica: acesso a ambiente só em 2 pontos —
kaggle_client.py (os.environ.get("KAGGLE_API_TOKEN")) e executors.py
(os.environ como fonte da allowlist do executor). Nenhum os.getenv/
putenv/unsetenv/environb, nenhum from-import de os. O script da sonda
em isolation_probe.py é string executada dentro do isolamento (lê
os.environ lá dentro p/ conferir ambiente limpo); AST não a vê —
exceção documentada, igual aos guardiões de imports/escrita.

Com token FICTÍCIO: repr, erros de validação, HTTP 401 e falha de
transporte não ecoam o valor; ambiente do executor montado de uma
base com segredos fictícios não repassa nenhuma chave fora da
allowlist. Defesa contra fiação acidental, não contra código
malicioso no processo; getattr dinâmico com nome montado em runtime
segue fora (limite conhecido dos demais guardiões).
"""
import ast
import unittest
import urllib.error
from pathlib import Path

SRC = Path(__file__).parents[1] / "src" / "lume_fabrica"
ENV_ATTRS = {"environ", "environb", "getenv", "putenv", "unsetenv"}
EXPECTED = {("executors.py", "environ"), ("kaggle_client.py", "environ")}
FAKE = "FAKE-TOKEN-0123456789abcdef-NAO-E-REAL"


def _env_accesses(path, tree):
    os_aliases = {"os"}
    from_names = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name == "os":
                    os_aliases.add(a.asname or "os")
        elif isinstance(node, ast.ImportFrom) and node.module == "os" \
                and node.level == 0:
            for a in node.names:
                if a.name in ENV_ATTRS:
                    from_names[a.asname or a.name] = a.name
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr in ENV_ATTRS \
                and isinstance(node.value, ast.Name) \
                and node.value.id in os_aliases:
            found.append((path.name, node.attr))
        elif isinstance(node, ast.Name) and node.id in from_names \
                and isinstance(node.ctx, ast.Load):
            found.append((path.name, from_names[node.id]))
        elif isinstance(node, ast.Call) \
                and isinstance(node.func, ast.Name) \
                and node.func.id == "getattr" and len(node.args) >= 2 \
                and isinstance(node.args[0], ast.Name) \
                and node.args[0].id in os_aliases \
                and isinstance(node.args[1], ast.Constant) \
                and node.args[1].value in ENV_ATTRS:
            found.append((path.name, node.args[1].value))
    return found


class ContratoSegredosEnvTest(unittest.TestCase):
    def test_inventario_exato_de_acesso_ao_ambiente(self):
        found = []
        for path in sorted(SRC.glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            found += _env_accesses(path, tree)
        self.assertEqual(sorted(found), sorted(EXPECTED))

    def test_token_ficticio_nao_vaza_em_repr_nem_erros(self):
        from lume_fabrica.kaggle_client import KaggleClient

        def transport_401(method, url, headers, timeout):
            # O header é o único destino legítimo do token.
            self.assertEqual(headers["Authorization"], f"Bearer {FAKE}")
            return 401, b"{}", {}

        client = KaggleClient(token=FAKE, transport=transport_401)
        self.assertNotIn(FAKE, repr(client))
        with self.assertRaises(Exception) as ctx:
            client._get_json("competitions/list")
        self.assertNotIn(FAKE, str(ctx.exception))

        def transport_offline(method, url, headers, timeout):
            raise urllib.error.URLError("sem rede (fictício)")

        client = KaggleClient(token=FAKE, transport=transport_offline,
                              max_retries=0)
        with self.assertRaises(Exception) as ctx:
            client._get_json("competitions/list")
        self.assertNotIn(FAKE, str(ctx.exception))

        for bad in (FAKE + "x" * 5000, FAKE + "é"):
            with self.assertRaises(Exception) as ctx:
                KaggleClient(token=bad)
            self.assertNotIn(FAKE, str(ctx.exception))

    def test_ambiente_executor_nao_repassa_segredos_da_base(self):
        from lume_fabrica.executors import (
            EXECUTOR_ENV_ALLOWLIST, clean_executor_environment)
        base = {"PATH": "/usr/bin:/bin", "KAGGLE_API_TOKEN": FAKE,
                "GITHUB_TOKEN": FAKE, "OPENAI_API_KEY": FAKE,
                "SSH_AUTH_SOCK": "/tmp/fake.sock", "HOME": "/home/fake"}
        env = clean_executor_environment("/tmp/copia-fake", base)
        self.assertLessEqual(set(env), set(EXECUTOR_ENV_ALLOWLIST))
        self.assertNotIn(FAKE, " ".join(env.values()))
        self.assertNotEqual(env["HOME"], "/home/fake")


if __name__ == "__main__":
    unittest.main()
