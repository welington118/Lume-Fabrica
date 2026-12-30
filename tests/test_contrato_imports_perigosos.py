"""Guardião de imports perigosos (rede/subprocess/carregamento dinâmico).

Varre src/lume_fabrica por AST (imports em qualquer nível, inclusive
aninhados em função). Lista fechada, medida na árvore real 2026-12-30:

- rede (socket/urllib/http/ftplib/smtplib/telnetlib/ssl): só
  kaggle_client.py, e só urllib.* + ssl;
- processo (subprocess/multiprocessing/pty): só executors.py e
  isolation_probe.py, e só subprocess;
- dinâmico (importlib/runpy/pkgutil/ctypes/cffi/pickle/marshal/code/
  codeop): nenhum arquivo;
- chamadas dinâmicas (__import__/eval/exec/compile builtins) e
  os.system/popen/exec*/spawn*/fork*: nenhum arquivo.

Limite conhecido: o script da sonda em isolation_probe.py é uma string
(import socket/subprocess dentro dela) executada dentro do isolamento;
AST não a vê como import — exceção documentada, não coberta aqui.
Defesa contra fiação acidental, não contra código malicioso no processo.
"""
import ast
import unittest
from pathlib import Path

SRC = Path(__file__).parents[1] / "src" / "lume_fabrica"

NETWORK_ROOTS = {"socket", "urllib", "http", "ftplib", "smtplib",
                 "telnetlib", "ssl", "asyncio"}
NETWORK_ALLOWED = {"kaggle_client.py": {"urllib", "ssl"}}
PROCESS_ROOTS = {"subprocess", "multiprocessing", "pty"}
PROCESS_ALLOWED = {"executors.py": {"subprocess"},
                   "isolation_probe.py": {"subprocess"}}
DYNAMIC_ROOTS = {"importlib", "runpy", "pkgutil", "ctypes", "cffi",
                 "pickle", "marshal", "code", "codeop", "zipimport"}
DYNAMIC_CALLS = {"__import__", "eval", "exec", "compile"}
OS_PROCESS_ATTRS = {"system", "popen", "fork", "forkpty", "posix_spawn",
                    "posix_spawnp"}
OS_PROCESS_PREFIXES = ("exec", "spawn")


def _root(module):
    return (module or "").split(".")[0]


def _violations(path, tree):
    found = []
    for node in ast.walk(tree):
        modules = []
        if isinstance(node, ast.Import):
            modules = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            modules = [node.module or ""]
            # from urllib import request -> urllib.request também conta
            modules += [f"{node.module}.{a.name}" for a in node.names
                        if node.module]
        for module in modules:
            root = _root(module)
            if root in NETWORK_ROOTS and root not in \
                    NETWORK_ALLOWED.get(path.name, set()):
                found.append(f"{path.name}:{node.lineno} rede {module}")
            if root in PROCESS_ROOTS and root not in \
                    PROCESS_ALLOWED.get(path.name, set()):
                found.append(f"{path.name}:{node.lineno} processo {module}")
            if root in DYNAMIC_ROOTS:
                found.append(f"{path.name}:{node.lineno} dinâmico {module}")
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id in DYNAMIC_CALLS:
                found.append(
                    f"{path.name}:{node.lineno} chamada {func.id}()")
            if isinstance(func, ast.Attribute) and \
                    func.attr in DYNAMIC_CALLS and \
                    isinstance(func.value, ast.Name) and \
                    func.value.id == "builtins":
                found.append(
                    f"{path.name}:{node.lineno} builtins.{func.attr}()")
            if isinstance(func, ast.Attribute) and \
                    isinstance(func.value, ast.Name) and \
                    func.value.id == "os" and (
                        func.attr in OS_PROCESS_ATTRS or
                        func.attr.startswith(OS_PROCESS_PREFIXES)):
                found.append(
                    f"{path.name}:{node.lineno} os.{func.attr}()")
    return found


def _all_violations():
    found = []
    for path in sorted(SRC.glob("*.py")):
        found += _violations(path, ast.parse(path.read_text("utf-8")))
    return found


class TestContratoImportsPerigosos(unittest.TestCase):
    def test_sem_imports_fora_da_lista(self):
        self.assertEqual([], _all_violations())

    def test_inventario_rede_e_processo_exato(self):
        inventory = {}
        for path in sorted(SRC.glob("*.py")):
            tree = ast.parse(path.read_text("utf-8"))
            roots = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    roots |= {_root(a.name) for a in node.names}
                elif isinstance(node, ast.ImportFrom) and node.level == 0:
                    roots.add(_root(node.module))
            marked = roots & (NETWORK_ROOTS | PROCESS_ROOTS | DYNAMIC_ROOTS)
            if marked:
                inventory[path.name] = sorted(marked)
        self.assertEqual(
            {"executors.py": ["subprocess"],
             "isolation_probe.py": ["subprocess"],
             "kaggle_client.py": ["ssl", "urllib"]},
            inventory)


if __name__ == "__main__":
    unittest.main()
