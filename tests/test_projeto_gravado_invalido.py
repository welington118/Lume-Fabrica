"""Banco antigo/adulterado: projeto gravado inválido não volta a circular.

add_project já barrava branch protegida no cadastro novo, mas a leitura
(get/list/status/create_task) aceitava linha antiga com main/PLAY e a
propagava como destino autorizado. Agora a leitura valida e falha
fechado, sem reescrever o cadastro em silêncio.
"""
import tempfile
import unittest
from pathlib import Path

from lume_fabrica.models import Project
from lume_fabrica.store import Store

VALID = Project("ok", "OK", "owner/repo", "dev/isolada")


def insert_raw(store, project_id, branch, repository="owner/repo",
               test_command=""):
    with store.db:
        store.db.execute(
            "INSERT INTO projects VALUES (?,?,?,?,?,?,?)",
            (project_id, "Antigo", repository, branch, "", test_command, ""))


class ProjetoGravadoInvalidoTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.tmp.name) / "fabrica.db")

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_branch_protegida_antiga_barrada_na_leitura(self):
        for i, branch in enumerate(
                ("main", "PLAY", "refs/heads/master", "origin/main")):
            insert_raw(self.store, f"velho{i}", branch)
            with self.assertRaisesRegex(ValueError, "protegida"):
                self.store.get_project(f"velho{i}")

    def test_list_status_e_create_task_falham_fechado(self):
        self.store.add_project(VALID)
        insert_raw(self.store, "velho", "main")
        with self.assertRaisesRegex(ValueError, "protegida"):
            self.store.list_projects()
        with self.assertRaisesRegex(ValueError, "protegida"):
            self.store.status()
        with self.assertRaisesRegex(ValueError, "protegida"):
            self.store.create_task(project_id="velho", agent_id="architecture",
                                   title="Analisar", kind="analyze")

    def test_repository_url_e_comando_multilinha_barrados(self):
        insert_raw(self.store, "url", "dev/x",
                   repository="https://example.invalid/owner/repo")
        with self.assertRaisesRegex(ValueError, "repository"):
            self.store.get_project("url")
        insert_raw(self.store, "cmd", "dev/x", test_command="ok\nrm -rf /")
        with self.assertRaisesRegex(ValueError, "test_command"):
            self.store.get_project("cmd")

    def test_projeto_valido_continua_lendo_e_linha_nao_e_reescrita(self):
        self.store.add_project(VALID)
        insert_raw(self.store, "velho", "main")
        self.assertEqual(self.store.get_project("ok"), VALID)
        row = self.store.db.execute(
            "SELECT authorized_branch FROM projects WHERE id='velho'"
        ).fetchone()
        self.assertEqual(row[0], "main")  # sem migração silenciosa


if __name__ == "__main__":
    unittest.main()
