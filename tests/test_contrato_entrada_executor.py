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
FORBIDDEN_ATTRS = {"execute", "run_gated", "make_executor"}


def _const_str(node):
    """Dobra literais e concatenação de literais ("exe" + "cute")."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _const_str(node.left), _const_str(node.right)
        if left is not None and right is not None:
            return left + right
    return None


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


def _is_executor_source_name(name):
    low = name.lower()
    return "adapter" in low or "executor" in low


def _expr_tainted(node, tainted):
    """True se a expressão pode carregar um adapter/executor.

    Fontes: nome adapter/executor, nome contaminado, make_executor(),
    construtor *Adapter/*Executor, atributo .adapter/.executor ou
    atributo contaminado (self.x), e propagação por tupla/lista/dict/
    set, IfExp, BoolOp, subscrito de recipiente contaminado e walrus.
    """
    if node is None:
        return False
    if isinstance(node, ast.Name):
        return node.id in tainted or _is_executor_source_name(node.id)
    if isinstance(node, ast.Attribute):
        if _is_executor_source_name(node.attr):
            return True
        return ast.unparse(node) in tainted
    if isinstance(node, ast.Call):
        func = node.func
        fname = func.id if isinstance(func, ast.Name) else (
            func.attr if isinstance(func, ast.Attribute) else "")
        if fname == "make_executor" or fname.endswith(
                ("Adapter", "Executor")):
            return True
        return False
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return any(_expr_tainted(elt, tainted) for elt in node.elts)
    if isinstance(node, ast.Dict):
        return any(_expr_tainted(v, tainted) for v in node.values)
    if isinstance(node, ast.IfExp):
        return (_expr_tainted(node.body, tainted)
                or _expr_tainted(node.orelse, tainted))
    if isinstance(node, ast.BoolOp):
        return any(_expr_tainted(v, tainted) for v in node.values)
    if isinstance(node, ast.Subscript):
        return _expr_tainted(node.value, tainted)
    if isinstance(node, ast.NamedExpr):
        return _expr_tainted(node.value, tainted)
    if isinstance(node, ast.Starred):
        return _expr_tainted(node.value, tainted)
    return False


def _bind_target(target, value, tainted):
    """Liga target ao valor; reatribuição limpa a contaminação."""
    if isinstance(target, ast.Name):
        if _expr_tainted(value, tainted):
            tainted.add(target.id)
        else:
            tainted.discard(target.id)
    elif isinstance(target, ast.Attribute):
        key = ast.unparse(target)
        if _expr_tainted(value, tainted):
            tainted.add(key)
        else:
            tainted.discard(key)
    elif isinstance(target, (ast.Tuple, ast.List)):
        if isinstance(value, (ast.Tuple, ast.List)) and \
                len(value.elts) == len(target.elts):
            for elt, val in zip(target.elts, value.elts):
                _bind_target(elt, val, tainted)
        else:
            for elt in target.elts:
                _bind_target(elt, value, tainted)
    elif isinstance(target, ast.Starred):
        _bind_target(target.value, value, tainted)


def _param_tainted(arg):
    if _is_executor_source_name(arg.arg):
        return True
    ann = ast.unparse(arg.annotation) if arg.annotation else ""
    return "ExecutorAdapter" in ann or ann.endswith("Executor")


def _flow_violations(name, tree):
    """getattr dinâmico sobre alias de executor, por escopo, em ordem.

    Análise sequencial simples (não é prova de fluxo completa):
    branches são percorridos em ordem textual e reatribuição limpa.
    Nome constante seguro (ex.: "preflight") continua permitido;
    nome constante proibido já é barrado pelo teste anterior.
    """
    violations = []

    def check_calls(node, tainted):
        for child in ast.walk(node):
            if isinstance(child, ast.NamedExpr) and isinstance(
                    child.target, ast.Name):
                _bind_target(child.target, child.value, tainted)
            if not (isinstance(child, ast.Call)
                    and isinstance(child.func, ast.Name)
                    and child.func.id == "getattr"
                    and len(child.args) >= 2):
                continue
            if _const_str(child.args[1]) is not None:
                continue
            if _expr_tainted(child.args[0], tainted):
                violations.append(
                    f"{name}:{child.lineno} getattr dinâmico sobre "
                    f"alias de executor ({ast.unparse(child.args[0])})")

    def visit_body(body, tainted):
        for stmt in body:
            visit_stmt(stmt, tainted)

    def visit_stmt(stmt, tainted):
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            inner = set()
            args = stmt.args
            for arg in (list(args.posonlyargs) + list(args.args)
                        + list(args.kwonlyargs)):
                if _param_tainted(arg):
                    inner.add(arg.arg)
            if args.vararg and _param_tainted(args.vararg):
                inner.add(args.vararg.arg)
            if args.kwarg and _param_tainted(args.kwarg):
                inner.add(args.kwarg.arg)
            # Atributos contaminados (self.x) valem entre métodos.
            inner |= {t for t in tainted if "." in t}
            visit_body(stmt.body, inner)
            tainted |= {t for t in inner if "." in t}
            return
        if isinstance(stmt, ast.ClassDef):
            visit_body(stmt.body, set(tainted))
            return
        if isinstance(stmt, ast.Assign):
            check_calls(stmt.value, tainted)
            for target in stmt.targets:
                _bind_target(target, stmt.value, tainted)
            return
        if isinstance(stmt, ast.AnnAssign):
            if stmt.value is not None:
                check_calls(stmt.value, tainted)
                _bind_target(stmt.target, stmt.value, tainted)
            elif isinstance(stmt.target, ast.Name) and stmt.annotation \
                    and "ExecutorAdapter" in ast.unparse(stmt.annotation):
                tainted.add(stmt.target.id)
            return
        if isinstance(stmt, (ast.For, ast.AsyncFor)):
            check_calls(stmt.iter, tainted)
            _bind_target(stmt.target, stmt.iter, tainted)
            visit_body(stmt.body, tainted)
            visit_body(stmt.orelse, tainted)
            return
        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                check_calls(item.context_expr, tainted)
                if item.optional_vars is not None:
                    _bind_target(item.optional_vars,
                                 item.context_expr, tainted)
            visit_body(stmt.body, tainted)
            return
        # Demais instruções: checa chamadas e desce nos blocos aninhados.
        for child in ast.iter_child_nodes(stmt):
            if isinstance(child, ast.stmt):
                visit_stmt(child, tainted)
            elif isinstance(child, ast.expr):
                check_calls(child, tainted)
            elif isinstance(child, ast.excepthandler):
                visit_body(child.body, tainted)

    visit_body(tree.body, set())
    return violations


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
                if name == "store.py" and receiver in (
                        "self.db", "backup_db"):
                    continue  # SQLite (banco e snapshot), não executor
                if name == "store.py" and receiver in ("check", "fold") \
                        and _enclosing_function(tree, node) == \
                        "restore_backup":
                    # SQLite no temporario de restore (integrity_check
                    # e dobra do WAL), nao executor; revisado na
                    # sonda restore-seguro 2026-12-31.
                    continue
                if name == "store.py" and receiver == "self.cursor()" \
                        and _enclosing_function(tree, node) == "execute":
                    # _StoreConnection.execute delegando ao cursor
                    # SQLite guardado (dono/busy), nao executor;
                    # revisado na sonda backup-residuais 2026-12-31.
                    continue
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

    def test_sem_referencia_atributo_fora_do_gate(self):
        # Qualquer referência (não só chamada): fecha alias
        # f = adapter.execute, functools.partial(adapter.execute),
        # type(adapter).execute e module.run_gated/make_executor.
        violations = []
        for name, tree in _trees():
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Attribute)
                        and node.attr in FORBIDDEN_ATTRS):
                    continue
                receiver = ast.unparse(node.value)
                if name == "store.py" and receiver in (
                        "self.db", "backup_db") \
                        and node.attr == "execute":
                    continue  # SQLite (banco e snapshot), não executor
                if name == "store.py" and receiver in ("check", "fold") \
                        and node.attr == "execute" \
                        and _enclosing_function(tree, node) == \
                        "restore_backup":
                    # Idem test_execute_so_dentro_do_gate_ou_super:
                    # SQLite no temporario de restore, nao executor.
                    continue
                if name == "store.py" and node.attr == "execute" and (
                        receiver in ("super()", "self.cursor()")) \
                        and _enclosing_function(tree, node) == "execute":
                    # Delegacao das subclasses SQLite do Store
                    # (_StoreCursor/_StoreConnection.execute) a
                    # superclasse/cursor; revisado 2026-12-31.
                    continue
                if name == "executors.py" and node.attr == "execute" and (
                        receiver == "super()"
                        or _enclosing_function(tree, node) == "run_gated"):
                    continue
                violations.append(f"{name}:{node.lineno} {receiver}.{node.attr}")
        self.assertEqual(violations, [])

    def test_sem_acesso_dinamico_ao_executor(self):
        # Fecha getattr/attrgetter/__getattribute__ com nome proibido
        # (literal ou concatenado), getattr com nome não-constante sobre
        # adapter/executor, alias de getattr e subscrito ["execute"].
        violations = []
        for name, tree in _trees():
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    func = node.func
                    fname = func.id if isinstance(func, ast.Name) else (
                        func.attr if isinstance(func, ast.Attribute) else None)
                    if fname in ("getattr", "attrgetter",
                                 "__getattribute__") and node.args:
                        # attrgetter("execute"): nome é o 1º argumento;
                        # getattr(obj, nome): é o 2º.
                        name_arg = node.args[0] if fname in ("attrgetter", "__getattribute__") \
                            else (node.args[1] if len(node.args) >= 2
                                  else None)
                        folded = _const_str(name_arg) \
                            if name_arg is not None else None
                        if folded in FORBIDDEN_ATTRS:
                            violations.append(
                                f"{name}:{node.lineno} {fname}({folded})")
                        elif fname == "getattr" and folded is None \
                                and name_arg is not None:
                            receiver = ast.unparse(node.args[0]).lower()
                            if "adapter" in receiver \
                                    or "executor" in receiver:
                                violations.append(
                                    f"{name}:{node.lineno} "
                                    "getattr dinâmico sobre executor")
                if isinstance(node, (ast.Assign, ast.AnnAssign)):
                    value = node.value
                    if isinstance(value, ast.Name) \
                            and value.id == "getattr":
                        violations.append(
                            f"{name}:{node.lineno} alias de getattr")
                if isinstance(node, ast.Subscript):
                    folded = _const_str(node.slice)
                    if folded in FORBIDDEN_ATTRS:
                        violations.append(
                            f"{name}:{node.lineno} subscrito [{folded}]")
        self.assertEqual(violations, [])

    def test_sem_getattr_dinamico_sobre_alias_executor(self):
        # Fluxo simples: x = adapter; getattr(x, nome) e cadeias de
        # alias/recipiente/desempacotamento também são barrados.
        violations = []
        for name, tree in _trees():
            violations.extend(_flow_violations(name, tree))
        self.assertEqual(violations, [])


if __name__ == "__main__":
    unittest.main()
