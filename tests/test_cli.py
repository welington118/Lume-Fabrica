"""CLI de ponta a ponta (antes: cli.py com 0% de cobertura, nunca importado).

Tudo em diretorio temporario, sem rede e sem tocar projeto real.
Aprovacao aqui e decisao local ficticia de teste, nao autorizacao humana.
"""
import contextlib
import hashlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

from lume_fabrica.cli import main
from lume_fabrica.store import Store


class CliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = str(self.root / "fabrica.db")

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = main(["--db", self.db, *argv])
        return rc, out.getvalue(), err.getvalue()

    def run_json(self, *argv):
        rc, out, err = self.run_cli(*argv)
        self.assertEqual(rc, 0, err)
        return json.loads(out)

    def add_project(self, name="Projeto Teste"):
        return self.run_json(
            "add-project", "--id", "proj-teste", "--name", name,
            "--repository", "welington118/Lume-Fabrica",
            "--branch", "dev/teste")

    def test_fluxo_completo_init_ciclo_run_status(self):
        init = self.run_json("init")
        self.assertTrue(init["initialized"])
        self.assertGreater(init["agents"], 0)
        self.assertEqual(len(self.run_json("agents")), init["agents"])

        project = self.add_project()
        self.assertEqual(project["id"], "proj-teste")

        ids = self.run_json("create-cycle", "--project", "proj-teste",
                            "--cycle-id", "c1")["task_ids"]
        self.assertEqual(len(ids), 7)
        # Idempotente: mesmo cycle-id nao duplica tarefas.
        again = self.run_json("create-cycle", "--project", "proj-teste",
                              "--cycle-id", "c1")["task_ids"]
        self.assertEqual(ids, again)

        results = self.run_json("run")
        self.assertEqual([r["status"] for r in results], ["done"] * 7)
        # Fila ociosa: rodar de novo nao executa nada.
        self.assertEqual(self.run_json("run"), [])

        status = self.run_json("status")
        self.assertEqual(status["tasks_by_status"], {"done": 7})
        self.assertEqual(len(status["reports"]), 1)

    def test_add_project_imprime_cadastro_normalizado(self):
        project = self.run_json(
            "add-project", "--id", " proj-teste ", "--name", "  Nome  ",
            "--repository", "welington118/Lume-Fabrica",
            "--branch", " dev/teste ")
        self.assertEqual(project["id"], "proj-teste")
        self.assertEqual(project["name"], "Nome")
        self.assertEqual(project["authorized_branch"], "dev/teste")

    def test_dashboard_escapa_html_do_usuario(self):
        self.add_project(name="<script>alert(1)</script>")
        output = self.root / "painel.html"
        result = self.run_json("dashboard", "--output", str(output))
        self.assertEqual(result["dashboard"], str(output))
        html = output.read_text(encoding="utf-8")
        self.assertIn("&lt;script&gt;", html)
        self.assertNotIn("<script>alert", html)

    def test_aprovacoes_listar_e_decidir(self):
        self.add_project()
        ids = self.run_json("create-cycle", "--project", "proj-teste",
                            "--cycle-id", "c1")["task_ids"]
        store = Store(self.db)
        approval_id = store.request_approval(ids[0], "push-branch-teste")
        store.close()

        listed = self.run_json("approvals")
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0]["status"], "pending")

        decided = self.run_json("approve", str(approval_id),
                                "--by", "teste-local")
        self.assertEqual(decided["status"], "approved")
        self.assertEqual(decided["task_status"], "pending")

        # Decidir de novo: erro limpo, sem traceback.
        rc, _, err = self.run_cli("approve", str(approval_id),
                                  "--by", "teste-local")
        self.assertEqual(rc, 2)
        self.assertIn("já decidida", json.loads(err)["error"])

    def test_reject_sem_motivo_e_erro_limpo(self):
        self.add_project()
        ids = self.run_json("create-cycle", "--project", "proj-teste",
                            "--cycle-id", "c1")["task_ids"]
        store = Store(self.db)
        approval_id = store.request_approval(ids[0], "acao-teste")
        store.close()
        rc, _, err = self.run_cli("reject", str(approval_id),
                                  "--by", "teste-local")
        self.assertEqual(rc, 2)
        self.assertIn("Motivo obrigatório", json.loads(err)["error"])

    def test_erros_de_uso_sem_traceback(self):
        cases = [
            (("approve", "999", "--by", "x"), "Aprovação não encontrada: 999"),
            (("create-cycle", "--project", "nada", "--cycle-id", "c"),
             "Projeto não cadastrado: nada"),
            (("sha256", str(self.root / "nao-existe")), "No such file"),
            (("add-project", "--id", "ID INVALIDO", "--name", "x",
              "--repository", "a/b", "--branch", "dev/x"), "project.id"),
        ]
        for argv, trecho in cases:
            with self.subTest(argv=argv):
                rc, out, err = self.run_cli(*argv)
                self.assertEqual(rc, 2)
                self.assertNotIn("Traceback", err)
                self.assertIn(trecho, json.loads(err)["error"])

    def test_max_steps_invalido_rejeitado(self):
        for value in ("0", "-5"):
            with self.subTest(value=value):
                with contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as ctx:
                        main(["--db", self.db, "run",
                              "--max-steps", value])
                self.assertEqual(ctx.exception.code, 2)

    def test_audit_e_sha256(self):
        app = self.root / "app"
        app.mkdir()
        (app / "build.gradle.kts").write_text("// gradle\n", encoding="utf-8")
        # Valor montado em runtime: nenhum segredo literal neste arquivo.
        fake = "api_" + "key = \"" + "Z" * 24 + "\"\n"
        (app / "config.txt").write_text(fake, encoding="utf-8")

        rc, out, _ = self.run_cli("audit", str(app))
        self.assertEqual(rc, 1)  # achado de segredo nao passa verde
        audit = json.loads(out)
        self.assertTrue(audit["analysis"]["exists"])
        kinds = {f["kind"] for f in audit["secret_findings"]}
        self.assertIn("generic-secret-assignment", kinds)

        rc, out, _ = self.run_cli("audit", str(self.root / "nada"))
        self.assertEqual(rc, 1)  # nao varrido tambem nao passa verde
        missing = json.loads(out)
        clean = self.root / "limpo"; clean.mkdir()
        self.assertEqual(self.run_json("audit", str(clean))["scanned"], True)
        self.assertFalse(missing["analysis"]["exists"])
        # Antes []: escondia o scan-error do scan interno e parecia
        # consistente com "varrido e limpo" p/ quem le so findings.
        self.assertEqual([f["kind"] for f in missing["secret_findings"]],
                         ["scan-error"])
        self.assertEqual(missing["finding_count"], 1)

        target = app / "build.gradle.kts"
        sha = self.run_json("sha256", str(target))
        self.assertEqual(
            sha["sha256"],
            hashlib.sha256(target.read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
