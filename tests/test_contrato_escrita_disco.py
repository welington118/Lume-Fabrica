"""Guardião do contrato de escrita em disco (inventário exato).

Medido na árvore real 2026-12-30. Toda escrita/exclusão/movimentação
em src/lume_fabrica tem de estar neste inventário; escrita nova em
qualquer arquivo (inclusive os hoje sem escrita) quebra o teste e
exige revisão do caminho legítimo e de suas guardas:

- workspace_evidence.py: cópia isolada verificada (destino novo/vazio
  reconferido após snapshot, fora da origem, escrita só por dir_fd com
  O_CREAT|O_EXCL|O_NOFOLLOW, hash conferido, rollback do que criou —
  unlink/rmdir só de entradas criadas pela própria cópia);
- store.py: mkdir do pai + sqlite3.connect no caminho configurado;
  backup_to grava snapshot em temporario imprevisivel marcado com o
  pid O_EXCL 0600 (os.open x2: criar e fsync), sqlite3.connect no
  temporario, hardlink_to atomico p/ o destino novo (nunca
  sobrescreve), unlink do temporario que ele mesmo criou e unlink
  de orfao na limpeza oportunista (so nome exato de temporario,
  arquivo regular via lstat, pid dono morto + mtime >=1 h ou legado
  sem pid >=24 h; temporario de execucao viva nunca apagado -
  revisado na sonda backup-residuais 2026-12-31); restore_backup
  copia o backup p/ temporario marcado O_EXCL 0600 (os.open/os.fdopen/
  write), valida sha256/integrity_check/conteudo no temporario
  (sqlite3.connect x2), hardlink_to atomico p/ caminho novo limpo
  (destino existente ou com sidecar recusado), unlink so do
  temporario/sidecars que ele criou - revisado na sonda
  restore-seguro 2026-12-31;
- simulated_operation.py / android_mock_pipeline.py: só dentro do
  workdir resolvido, plano/spec vinculados à aprovação, _validate_*
  recusa absoluto/".."/symlink/sensível/ignorado antes de aplicar,
  os.open com O_NOFOLLOW, rollback em falha;
- cli.py: dashboard --output só .html/.htm, não symlink, não o banco;
- isolation_probe.py: canários (chmod 0600), symlink temporário na
  cópia isolada removido no finally, relatório JSON em report_path.
  Exceção: o script da sonda é string executada dentro do sandbox
  (open/unlink lá dentro não são AST deste processo).
- kaggle_client.py ".open:?": opener.open de rede, não disco —
  mantido no inventário p/ qualquer .open novo ser revisado.

Limites: Path.replace fica fora (colide com str.replace; os.replace
coberto), alias de os/Path e getattr dinâmico não cobertos, escrita
via subprocess coberta pelo guardião de imports. Defesa contra
fiação acidental, não contra código malicioso no processo.
"""
import ast
import unittest
from collections import Counter
from pathlib import Path

SRC = Path(__file__).parents[1] / "src" / "lume_fabrica"

WRITE_ATTRS = {"write_text", "write_bytes", "unlink", "rmdir", "mkdir",
               "touch", "symlink_to", "hardlink_to", "rename", "chmod",
               "fchmod", "write", "writelines", "truncate"}
OS_WRITE_ATTRS = {"open", "fdopen", "chmod", "fchmod", "unlink", "remove",
                  "rmdir", "removedirs", "mkdir", "makedirs", "rename",
                  "replace", "symlink", "link", "truncate", "chown",
                  "utime", "mknod", "mkfifo"}

EXPECTED = Counter({
    ("android_mock_pipeline.py", "mkdir"): 3,
    ("android_mock_pipeline.py", "os.fdopen"): 2,
    ("android_mock_pipeline.py", "os.open"): 2,
    ("android_mock_pipeline.py", "rmdir"): 1,
    ("android_mock_pipeline.py", "unlink"): 3,
    ("android_mock_pipeline.py", "write"): 2,
    ("android_mock_pipeline.py", "write_bytes"): 1,
    ("cli.py", "write_text"): 1,
    ("kaggle_client.py", ".open:?"): 1,
    ("simulated_operation.py", "mkdir"): 2,
    ("simulated_operation.py", "os.fdopen"): 1,
    ("simulated_operation.py", "os.open"): 1,
    ("simulated_operation.py", "rmdir"): 1,
    ("simulated_operation.py", "unlink"): 2,
    ("simulated_operation.py", "write"): 1,
    ("simulated_operation.py", "write_bytes"): 1,
    ("store.py", "mkdir"): 3,
    ("store.py", "os.fdopen"): 1,
    ("store.py", "os.open"): 5,
    ("store.py", "sqlite3.connect"): 4,
    ("store.py", "unlink"): 5,
    ("store.py", "write"): 1,
    ("store.py", "hardlink_to"): 2,
    ("workspace_evidence.py", "mkdir"): 1,
    ("workspace_evidence.py", "os.fchmod"): 3,
    ("workspace_evidence.py", "os.fdopen"): 3,
    ("workspace_evidence.py", "os.mkdir"): 1,
    ("workspace_evidence.py", "os.open"): 8,
    ("workspace_evidence.py", "os.rmdir"): 1,
    ("workspace_evidence.py", "os.unlink"): 3,
    ("workspace_evidence.py", "rmdir"): 1,
    ("workspace_evidence.py", "write"): 1,
})


def _mode(node, index):
    if len(node.args) > index and isinstance(node.args[index],
                                             ast.Constant):
        return str(node.args[index].value)
    return "?"


def _inventory():
    found = Counter()
    for path in sorted(SRC.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        aliases = {}
        from_imports = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in ("os", "shutil", "sqlite3"):
                        aliases[alias.asname or alias.name] = alias.name
            elif isinstance(node, ast.ImportFrom) and node.module in (
                    "os", "shutil", "sqlite3"):
                for alias in node.names:
                    from_imports[alias.asname or alias.name] = (
                        node.module, alias.name)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Name) and func.id in from_imports:
                module, attr = from_imports[func.id]
                if module == "shutil" or (
                        module == "os" and attr in OS_WRITE_ATTRS) or (
                        module == "sqlite3" and attr == "connect"):
                    found[(path.name, f"{module}.{attr}")] += 1
            elif isinstance(func, ast.Name) and func.id == "open":
                mode = _mode(node, 1)
                if mode == "?" or any(c in mode for c in "wax+"):
                    found[(path.name, f"open:{mode}")] += 1
            elif isinstance(func, ast.Attribute):
                base = func.value.id if isinstance(func.value,
                                                   ast.Name) else None
                base = aliases.get(base, base)
                if base == "os" and func.attr in OS_WRITE_ATTRS:
                    found[(path.name, f"os.{func.attr}")] += 1
                elif base == "shutil":
                    found[(path.name, f"shutil.{func.attr}")] += 1
                elif base == "sqlite3" and func.attr == "connect":
                    found[(path.name, "sqlite3.connect")] += 1
                elif func.attr in WRITE_ATTRS:
                    found[(path.name, func.attr)] += 1
                elif func.attr == "open":
                    mode = _mode(node, 0)
                    if mode == "?" or any(c in mode for c in "wax+"):
                        found[(path.name, f".open:{mode}")] += 1
    return found


class ContratoEscritaDiscoTest(unittest.TestCase):
    def test_inventario_exato_de_escrita(self):
        self.assertEqual(EXPECTED, _inventory())

    def test_arquivos_sem_escrita_continuam_sem(self):
        writers = {name for name, _ in _inventory()}
        self.assertEqual(
            {"android_mock_pipeline.py", "cli.py",
             "kaggle_client.py", "simulated_operation.py", "store.py",
             "workspace_evidence.py"}, writers)


if __name__ == "__main__":
    unittest.main()
