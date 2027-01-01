import copy
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

from lume_fabrica.dashboard import render_dashboard  # noqa: E402
from lume_fabrica.models import Project  # noqa: E402
from lume_fabrica.orchestrator import Orchestrator  # noqa: E402
from lume_fabrica.security import redact_text  # noqa: E402
from lume_fabrica.store import Store  # noqa: E402

BASE = {"projects": [], "agents": [], "recent_events": [], "reports": [],
        "tasks_by_status": {}, "approvals_by_status": {}}


def status(**mudancas):
    dados = copy.deepcopy(BASE)
    dados.update(mudancas)
    return dados


class TestDashboardHardening(unittest.TestCase):
    def test_segredo_ficticio_em_evento_e_repositorio_nao_sai_cru(self):
        fake_token = "ghp_" + "A" * 36
        html = render_dashboard(status(
            projects=[{"name": "x", "authorized_branch": "dev",
                       "repository": "https://user:senha" + "Ficticia123@github.com/a/b"}],
            recent_events=[{"level": "info",
                            "message": f"falha {fake_token} Bearer " + "B" * 30}],
        ))
        self.assertNotIn(fake_token, html)
        self.assertNotIn("senhaFicticia123", html)
        self.assertNotIn("B" * 30, html)
        self.assertIn("[REDACTED]", html)

    def test_redact_text_url_query_e_atribuicao_com_aspas(self):
        # Literais montados por concatenação: o auto-scan da cópia não
        # pode marcar o próprio teste como segredo.
        texto = redact_text(
            "https://u:p" + "Ficticia@host/x?" + "tok" + "en=abcFicticio123&ok=1 "
            + "pass" + "word: 'minha senha longa' normal")
        self.assertNotIn("pFicticia", texto)
        self.assertNotIn("abcFicticio123", texto)
        self.assertNotIn("minha senha longa", texto)
        self.assertIn("ok=1", texto)
        self.assertIn("normal", texto)
        with self.assertRaises(TypeError):
            redact_text(None)

    def test_entrada_malformada_erro_nomeado_sem_traceback_cru(self):
        casos = [
            None,
            {k: v for k, v in BASE.items() if k != "projects"},
            status(projects="abc"),
            status(projects=[None]),
            status(projects=[{"name": "x"}]),
            status(projects=[{"name": 1, "repository": "r",
                              "authorized_branch": "dev"}]),
            status(tasks_by_status=["pending"]),
            status(tasks_by_status={"pending": float("nan")}),
            status(tasks_by_status={"pending": True}),
            status(tasks_by_status={"pending": -1}),
            status(reports=[{"id": "1", "title": "t"}]),
        ]
        for caso in casos:
            with self.subTest(caso=repr(caso)[:60]):
                with self.assertRaises(ValueError):
                    render_dashboard(caso)

    def test_teto_de_itens_texto_e_controle(self):
        html = render_dashboard(status(
            recent_events=[{"level": "info", "message": "x" * 200_000}] * 20,
            agents=[{"name": f"a{i}", "responsibility": "r"}
                    for i in range(150)],
        ))
        self.assertLess(len(html), 100_000)
        self.assertIn("[truncado]", html)
        self.assertIn("mais 50 registro(s)", html)
        html = render_dashboard(status(
            recent_events=[{"level": "info",
                            "message": "ok\x1b[31mRED\x07 fim"}]))
        self.assertNotIn("\x1b", html)
        self.assertNotIn("\x07", html)

    def test_csp_e_escape_continuam(self):
        html = render_dashboard(status(
            projects=[{"name": "<script>alert(1)</script>",
                       "repository": "a/b", "authorized_branch": "dev"}]))
        self.assertIn("Content-Security-Policy", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertNotIn("<script>alert", html)


    def test_relatorio_do_ciclo_redige_segredo_do_status(self):
        fake_token = "ghp_" + "C" * 36
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(Path(tmp) / "fabrica.db")
            try:
                projeto = Project(id="proj-teste", name="Projeto Teste",
                                  repository="dono/repo-teste",
                                  authorized_branch="dev")
                orquestrador = Orchestrator(store)
                orquestrador.create_cycle(projeto, cycle_id="c1")
                store.log(None, f"evento com {fake_token}")
                orquestrador.run_until_idle()
                corpo = store.db.execute(
                    "SELECT body FROM reports ORDER BY id DESC LIMIT 1"
                ).fetchone()[0]
            finally:
                store.close()
        self.assertNotIn(fake_token, corpo)
        self.assertIn("[REDACTED]", corpo)


if __name__ == "__main__":
    unittest.main()
