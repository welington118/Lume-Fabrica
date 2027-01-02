"""status()/painel não vazam segredo de evento, agente, relatório ou contagem.

Sonda pré-correção: log com Bearer/api_key fictícios saía cru no JSON de
status, agente adulterado idem, status de tarefa adulterado vazava como
chave de contagem até no HTML do painel (só escapava HTML) e log de 5 MB
entrava sem teto. Só valores fictícios.
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.dashboard import render_dashboard  # noqa: E402
from lume_fabrica.models import Project  # noqa: E402
from lume_fabrica.store import Store  # noqa: E402

FAKE = "Bearer " + "A" * 30
FAKE_KEY = "segredo-ficticio-123"


class StatusSemVazamentoTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.tmp.name) / "x.db")
        self.store.seed_agents()
        self.store.add_project(Project(
            "proj", "Projeto", "dono/repo", "dev/isolada"))

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_log_redige_e_trunca_na_escrita(self):
        self.store.log(None, f"falha {FAKE} api_key={FAKE_KEY}")
        self.store.log(None, "x" * 100_000)
        rows = [r[0] for r in self.store.db.execute(
            "SELECT message FROM events ORDER BY id")]
        self.assertNotIn(FAKE, rows[0])
        self.assertNotIn(FAKE_KEY, rows[0])
        self.assertLessEqual(len(rows[1]), 2100)

    def test_status_redige_banco_antigo_adulterado(self):
        # Linha gravada antes da correção / adulterada à mão.
        self.store.db.execute(
            "INSERT INTO events(task_id,level,message,created_at) "
            "VALUES(NULL,'error',?,datetime('now'))", (f"erro {FAKE}",))
        self.store.db.execute(
            "UPDATE agents SET name=? WHERE id=(SELECT id FROM agents LIMIT 1)",
            (FAKE,))
        self.store.db.execute(
            "INSERT INTO reports(project_id,title,body,created_at) "
            "VALUES('proj',?,'corpo',datetime('now'))", (f"rel {FAKE}",))
        self.store.db.commit()
        status = self.store.status()
        self.assertNotIn(FAKE, json.dumps(status))
        self.assertNotIn(FAKE, render_dashboard(status))

    def test_contagem_status_desconhecido_falha_sem_ecoar_valor(self):
        self.store.db.execute("PRAGMA foreign_keys=OFF")
        self.store.db.execute(
            "INSERT INTO tasks(project_id,agent_id,title,kind,status,"
            "created_at,updated_at) VALUES('proj','a','t','k',?,"
            "datetime('now'),datetime('now'))", (FAKE,))
        self.store.db.commit()
        with self.assertRaises(ValueError) as ctx:
            self.store.status()
        self.assertNotIn(FAKE, str(ctx.exception))

    def test_dashboard_redige_chave_de_contagem_direta(self):
        status = self.store.status()
        status["tasks_by_status"] = {FAKE: 1}
        self.assertNotIn(FAKE, render_dashboard(status))

    def test_relatorio_redige_titulo_e_corpo_na_escrita(self):
        report_id = self.store.add_report(
            "proj", f"titulo {FAKE}", f"corpo api_key={FAKE_KEY}")
        title, body = self.store.db.execute(
            "SELECT title,body FROM reports WHERE id=?",
            (report_id,)).fetchone()
        self.assertNotIn(FAKE, title)
        self.assertNotIn(FAKE_KEY, body)

    def test_status_valido_continua_igual(self):
        self.store.log(None, "tudo certo")
        status = self.store.status()
        self.assertEqual(status["recent_events"][0]["message"], "tudo certo")
        self.assertTrue(status["agents"])
        self.assertIn("Lume Fábrica", render_dashboard(status))


if __name__ == "__main__":
    unittest.main()
