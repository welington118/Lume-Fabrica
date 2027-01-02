"""Campo complete / consistencia scanned x truncado (sonda
prova-complete.py, 2026-12-31). Antes nao havia complete: ignorado
por politica, extensoes truncadas e raiz symlink saiam rc=0
parecendo limpos, e scanned=true coexistia com scan-truncated sem
sinal de incompleto p/ quem le so scanned. Desenho: rc=0 so com
complete=true E zero findings; complete != limpo; analysis.complete
!= audit.complete. So segredos ficticios, sem rede.
"""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

from lume_fabrica.cli import main
from lume_fabrica.models import Project
from lume_fabrica.orchestrator import (Orchestrator, analyze_project_path,
                                       audit_completeness)
from lume_fabrica.store import Store

SECRET_LINE = "api_" + "key = \"" + "Z" * 24 + "\"\n"


class CompleteAuditoriaTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.db = str(self.root / "fabrica.db")

    def audit(self, root):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            rc = main(["--db", self.db, "audit", str(root)])
        return rc, json.loads(out.getvalue()), out.getvalue()

    def make(self, name, files=("a.txt",)):
        folder = self.root / name
        folder.mkdir(parents=True)
        for filename in files:
            (folder / filename).write_text("ok", encoding="utf-8")
        return folder

    def test_limpo_completo_unico_verde(self):
        rc, data, _ = self.audit(self.make("clean"))
        self.assertEqual(rc, 0)
        self.assertIs(data["complete"], True)
        self.assertEqual(data["incomplete_reasons"], [])
        self.assertIs(data["analysis"]["complete"], True)

    def test_segredo_completo_mas_nao_limpo(self):
        folder = self.make("secret", files=())
        (folder / "c.txt").write_text(SECRET_LINE, encoding="utf-8")
        rc, data, _ = self.audit(folder)
        self.assertEqual(rc, 1)
        self.assertIs(data["complete"], True)
        self.assertGreaterEqual(data["finding_count"], 1)

    def test_ignorado_incompleto_sem_finding_mas_rc1(self):
        folder = self.make("ign")
        (folder / "build").mkdir()
        (folder / "build" / "x.txt").write_text(SECRET_LINE,
                                                encoding="utf-8")
        rc, data, text = self.audit(folder)
        self.assertEqual(rc, 1)
        self.assertIs(data["complete"], False)
        self.assertIn("ignored-entries", data["incomplete_reasons"])
        self.assertIn('"complete": false', text)
        self.assertEqual(data["finding_count"], 0)

    def test_extensoes_e_marcadores_truncados_incompletos(self):
        ext = self.make("ext", files=tuple(f"f{i}.ext{i}"
                                           for i in range(25)))
        rc, data, _ = self.audit(ext)
        self.assertEqual(rc, 1)
        self.assertIn("extensions-truncated",
                      data["incomplete_reasons"])
        mono = self.root / "mono"
        for i in range(101):
            module = mono / f"mod{i:03d}"
            module.mkdir(parents=True)
            (module / "build.gradle").write_text("// x\n",
                                                 encoding="utf-8")
        analysis = analyze_project_path(mono)
        self.assertIs(analysis["complete"], False)
        self.assertIn("markers-truncated",
                      analysis["incomplete_reasons"])

    def test_scan_truncado_scanned_true_mas_incompleto(self):
        many = self.make("many", files=tuple(f"f{i:04d}.txt"
                                             for i in range(2001)))
        rc, data, _ = self.audit(many)
        self.assertEqual(rc, 1)
        self.assertIs(data["scanned"], True)
        self.assertIs(data["complete"], False)
        self.assertIn("scan-truncated", data["incomplete_reasons"])
        self.assertIs(data["analysis"]["complete"], True)

    def test_arquivo_truncado_e_scan_error_incompletos(self):
        big = self.make("big", files=())
        (big / "big.txt").write_bytes(b"a" * (1_048_576 + 1))
        rc, data, _ = self.audit(big)
        self.assertEqual(rc, 1)
        self.assertIn("scan-truncated-file",
                      data["incomplete_reasons"])
        err = self.make("err")
        os.mkfifo(err / "fifo")
        (err / "broken").symlink_to("nada-dentro")
        rc, data, _ = self.audit(err)
        self.assertEqual(rc, 1)
        self.assertIs(data["complete"], False)
        self.assertIn("scan-error", data["incomplete_reasons"])

    def test_arquivo_unico_nao_varrido_incompleto(self):
        solo = self.root / "solo.txt"
        solo.write_text("ok", encoding="utf-8")
        rc, data, _ = self.audit(solo)
        self.assertEqual(rc, 1)
        self.assertIs(data["scanned"], False)
        self.assertIs(data["complete"], False)
        self.assertIn("not-scanned", data["incomplete_reasons"])
        # Analise contou o arquivo; auditoria nao varreu segredo.
        self.assertIs(data["analysis"]["complete"], True)

    def test_raiz_symlink_fronteira_incompleta(self):
        real = self.make("real")
        link = self.root / "link-root"
        link.symlink_to(real, target_is_directory=True)
        rc, data, _ = self.audit(link)
        self.assertEqual(rc, 1)
        self.assertIs(data["scanned"], True)
        self.assertIs(data["complete"], False)
        self.assertIn("root-symlink", data["incomplete_reasons"])
        self.assertIs(data["analysis"]["root_symlink"], True)

    def test_symlink_interno_nao_bloqueia_fora_bloqueia(self):
        inner = self.root / "inner"
        (inner / "sub").mkdir(parents=True)
        (inner / "sub" / "a.txt").write_text("ok", encoding="utf-8")
        (inner / "atalho").symlink_to(inner / "sub",
                                      target_is_directory=True)
        rc, data, _ = self.audit(inner)
        self.assertEqual(rc, 0)
        self.assertIs(data["complete"], True)
        out_tree = self.make("out-tree")
        outside = self.root / "fora.txt"
        outside.write_text("ok", encoding="utf-8")
        (out_tree / "link.txt").symlink_to(outside)
        rc, data, _ = self.audit(out_tree)
        self.assertEqual(rc, 1)
        self.assertIn("symlink-outside-root",
                      data["incomplete_reasons"])
        self.assertEqual(data["analysis"]["symlinks_skipped_outside"],
                         1)

    def test_analise_truncada_e_ausente_incompletas(self):
        few = self.make("few", files=("a.txt", "b.txt", "c.txt"))
        analysis = analyze_project_path(few, max_files=2)
        self.assertIs(analysis["complete"], False)
        self.assertIn("analysis-truncated",
                      analysis["incomplete_reasons"])
        missing = analyze_project_path(self.root / "nada")
        self.assertIs(missing["complete"], False)
        self.assertIn("root-not-found", missing["incomplete_reasons"])

    def test_audit_completeness_uniao_e_kinds(self):
        analysis = {"incomplete_reasons": ["ignored-entries"]}
        result = audit_completeness(
            analysis,
            [{"kind": "generic-secret-assignment"},
             {"kind": "scan-truncated"}],
            scanned=True)
        self.assertEqual(result, {
            "complete": False,
            "incomplete_reasons": ["ignored-entries",
                                   "scan-truncated"]})
        # Finding sobre conteudo inspecionado nao incompleta.
        result = audit_completeness(
            {"incomplete_reasons": []},
            [{"kind": "sensitive-file"}], scanned=True)
        self.assertIs(result["complete"], True)
        result = audit_completeness({"incomplete_reasons": []}, [],
                                    scanned=False)
        self.assertEqual(result["incomplete_reasons"], ["not-scanned"])

    def test_tarefa_security_audit_complete_coerente(self):
        folder = self.make("proj")
        (folder / "build").mkdir()
        (folder / "build" / "x.txt").write_text(SECRET_LINE,
                                                encoding="utf-8")
        store = Store(self.root / "tarefa.db")
        self.addCleanup(store.close)
        orch = Orchestrator(store)
        orch.create_cycle(
            Project(id="p1", name="Projeto", repository="owner/repo",
                    authorized_branch="dev", local_path=str(folder)),
            cycle_id="c1")
        audit = orch.run_until_idle()[3]["result"]
        self.assertIs(audit["scanned"], True)
        self.assertIs(audit["complete"], False)
        self.assertIn("ignored-entries", audit["incomplete_reasons"])
        self.assertEqual(audit["finding_count"], 0)


if __name__ == "__main__":
    unittest.main()
