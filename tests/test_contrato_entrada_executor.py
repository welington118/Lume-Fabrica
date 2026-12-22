"""Guardião do contrato de entrada do executor (docs/CONTRATO_ENTRADA_EXECUTOR.md).

Varre src/ por AST: entrada de produção só via run_gated; execute() é
interno; chamadores/imports fora da lista fechada falham o teste.
"""
import ast
import unittest
from pathlib import Path

SRC = Path(__file__).parents[1] / "src" / "lume_fabrica"

RUN_GATED_CALLERS = {"simulated_operation.py", "android_mock_pipeline.py"}
EXECUTORS_IMPORTERS = RUN_GATED_CALLERS | {
    "isolation_probe.py", "workspace_evidence.py"}


def _trees():
    for path in sorted(SRC.glob("*.py")):
        yield path.name, ast.parse(path.read_text(encoding="utf-8"))


def _enclosing_function(tree, target):
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef):
            for child in ast.walk(node):
                if child is target:
                    return node.name
    return None


class ContratoEntradaExecutorTest(unittest.TestCase):
    def test_execute_so_dentro_do_gate_ou_super(self):
        violations = []
        for name, tree in _trees():
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Attribute)
                        and node.func.attr == "execute"):
                    continue
                receiver = ast.unparse(node.func.value)
                if name == "store.py" and receiver == "self.db":
                    continue  # SQLite, não executor
                if name == "executors.py" and (
                        receiver == "super()"
                        or _enclosing_function(tree, node) == "run_gated"):
                    continue
                violations.append(f"{name}:{node.lineno} {receiver}.execute()")
        self.assertEqual(violations, [])

    def test_run_gated_so_chamadores_permitidos(self):
        callers = set()
        for name, tree in _trees():
            if name == "executors.py":
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(
                        node.func, ast.Name) and node.func.id == "run_gated":
                    callers.add(name)
        self.assertEqual(callers, RUN_GATED_CALLERS)

    def test_make_executor_sem_chamador_producao(self):
        callers = []
        for name, tree in _trees():
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(
                        node.func, ast.Name) \
                        and node.func.id == "make_executor":
                    callers.append(f"{name}:{node.lineno}")
        self.assertEqual(callers, [])

    def test_import_executors_so_lista_fechada(self):
        importers = set()
        for name, tree in _trees():
            if name == "executors.py":
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and (
                        node.module or "").endswith("executors"):
                    importers.add(name)
                if isinstance(node, ast.Import) and any(
                        a.name.endswith("executors") for a in node.names):
                    importers.add(name)
        # Subconjunto, não igualdade: isolation_probe.py pode estar fora
        # da árvore publicada (PR sem probe) sem abrir a lista fechada.
        self.assertLessEqual(importers, EXECUTORS_IMPORTERS)

    def test_sem_getattr_execute_dinamico(self):
        violations = []
        for name, tree in _trees():
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(
                        node.func, ast.Name) and node.func.id == "getattr" \
                        and len(node.args) >= 2 \
                        and isinstance(node.args[1], ast.Constant) \
                        and node.args[1].value in (
                            "execute", "run_gated", "make_executor"):
                    violations.append(f"{name}:{node.lineno}")
        self.assertEqual(violations, [])


if __name__ == "__main__":
    unittest.main()
