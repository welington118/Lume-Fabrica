import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ / "tools"))
from validar_evidencia import main, validar  # noqa: E402


def exemplo():
    caminho = RAIZ / "templates" / "relatorio-evidencia.exemplo.json"
    return json.loads(caminho.read_text(encoding="utf-8"))


def provado_real():
    dados = exemplo()
    dados["exemplo_ficticio"] = False
    dados["data_hora"] = "2026-12-21T21:11:00-03:00"
    dados["execucoes"][0].update(status="provado", tentativas=1)
    dados["conclusao"]["status"] = "provado"
    return dados


class TestEvidenciaHardening(unittest.TestCase):
    def assertInvalido(self, dados, trecho):
        erros = validar(dados)
        self.assertTrue(any(trecho in e for e in erros), erros)

    def test_provado_real_coerente_e_valido(self):
        self.assertEqual(validar(provado_real()), [])

    def test_exemplo_ficticio_nunca_provado(self):
        dados = provado_real()
        dados["exemplo_ficticio"] = True
        self.assertInvalido(dados, "exemplo_ficticio")

    def test_provado_sem_tentativa_reprova(self):
        dados = provado_real()
        dados["execucoes"][0]["tentativas"] = 0
        self.assertInvalido(dados, "sem tentativa")

    def test_tipos_e_custo_finito(self):
        for mutacao, trecho in [
            (lambda d: d.update(versao_schema=True), "versao_schema"),
            (lambda d: d.update(custo_brl=float("nan")), "custo_brl"),
            (lambda d: d.update(custo_brl=float("inf")), "custo_brl"),
            (lambda d: d.update(executor=42), "executor"),
            (lambda d: d.update(arquivos_alterados="a.py"), "arquivos_alterados"),
            (lambda d: d.update(limitacoes=["  "]), "limitacoes"),
            (lambda d: d["escopo"].update(autorizado="tudo"), "autorizado"),
            (lambda d: d["escopo"].update(autorizado=[123]), "autorizado"),
            (lambda d: d["projeto"].update(pr=-1), "projeto.pr"),
            (lambda d: d["projeto"].update(commit_base=123), "commit_base"),
            (lambda d: d.update(artefato="app.apk"), "artefato"),
            (lambda d: d.update(artefato={"tamanho_bytes": -5}), "tamanho_bytes"),
            (lambda d: d.update(artefato={"sha256": "a" * 64}), "exige caminho"),
            (lambda d: d.update(data_hora="ontem"), "data_hora"),
            (lambda d: d.update(data_hora="2026-12-21T21:11:00"), "data_hora"),
        ]:
            dados = exemplo()
            mutacao(dados)
            self.assertInvalido(dados, trecho)

    def test_campos_desconhecidos_aninhados(self):
        for mutacao in [
            lambda d: d["projeto"].update(surpresa=1),
            lambda d: d["escopo"].update(surpresa=1),
            lambda d: d["execucoes"][0].update(surpresa=1),
            lambda d: d["conclusao"].update(surpresa=1),
            lambda d: d.update(artefato={"caminho": "a.apk", "surpresa": 1}),
        ]:
            dados = exemplo()
            mutacao(dados)
            self.assertInvalido(dados, "desconhecidos")

    def test_segredos_ficticios_detectados_placeholder_nao(self):
        for texto in ["Bearer " + "A" * 30,
                      "api" + "_key = " + '"abcdefgh12345678"',
                      "glpat-" + "B" * 24]:
            dados = exemplo()
            dados["limitacoes"] = [texto]
            self.assertInvalido(dados, "segredo")
        dados = exemplo()
        dados["limitacoes"] = ["token: pendente de registro pelo dono"]
        self.assertEqual(validar(dados), [])

    def test_main_recusa_duplicado_nan_e_grande(self):
        with tempfile.TemporaryDirectory() as tmp:
            for nome, conteudo in [
                ("dup.json", '{"versao_schema": 1, "versao_schema": 1}'),
                ("nan.json", '{"versao_schema": 1, "custo_brl": NaN}'),
            ]:
                caminho = Path(tmp) / nome
                caminho.write_text(conteudo, encoding="utf-8")
                self.assertEqual(main([str(caminho)]), 1)
            grande = Path(tmp) / "grande.json"
            with grande.open("wb") as handle:
                handle.truncate(5 * 1024 * 1024 + 1)
            self.assertEqual(main([str(grande)]), 1)
            valido = Path(tmp) / "valido.json"
            valido.write_text(json.dumps(provado_real()), encoding="utf-8")
            self.assertEqual(main([str(valido)]), 0)


if __name__ == "__main__":
    unittest.main()
