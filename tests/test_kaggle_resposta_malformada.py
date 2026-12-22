"""Resposta/argumentos malformados do cliente Kaggle (mock, sem rede).

Sonda 2026-12-22 provou antes da correção: NaN/Infinity/1e999 e chave
duplicada aceitos, itens não-objeto devolvidos, mine="false" filtrando
como True, jitter gigante/NaN dormindo sem teto e token não-ASCII ou
gigante aceito. Só valores fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))
from lume_fabrica.kaggle_client import KaggleAuthError, KaggleClient, KaggleError

FAKE = "token-falso-de-teste"


def client(body=b"[]", **kw):
    kw.setdefault("sleep", lambda s: None)
    kw.setdefault("jitter", lambda backoff: 0)
    return KaggleClient(token=FAKE, transport=lambda *a: (200, body, {}), **kw)


class RespostaMalformadaTest(unittest.TestCase):
    def test_constantes_e_numero_infinito_recusados(self):
        for body in (b'[{"x": NaN}]', b'[{"x": Infinity}]',
                     b'[{"x": -Infinity}]', b'[{"x": 1e999}]'):
            with self.assertRaises(KaggleError, msg=body):
                client(body).list_kernels()

    def test_chave_duplicada_recusada(self):
        with self.assertRaises(KaggleError):
            client(b'[{"ref": "a", "ref": "b"}]').list_kernels()

    def test_aninhamento_profundo_vira_erro_limpo(self):
        body = b"[" * 100000 + b"]" * 100000
        with self.assertRaises(KaggleError):
            client(body).list_kernels()

    def test_itens_devem_ser_objetos_e_lista_tem_teto(self):
        with self.assertRaises(KaggleError):
            client(b'["texto", 123, null]').list_datasets()
        with self.assertRaises(KaggleError):
            client(b"[" + b",".join(b"{}" for _ in range(1001)) + b"]").list_kernels()
        self.assertEqual(client(b'[{"ref": "ficticio"}]').list_kernels(),
                         [{"ref": "ficticio"}])

    def test_mine_e_search_validados(self):
        with self.assertRaises(TypeError):
            client().list_kernels(mine="false")
        with self.assertRaises(ValueError):
            client().list_kernels(search="a\r\nb")

    def test_token_nao_ascii_ou_gigante_recusado_sem_eco(self):
        for token in ("abc\U0001f600def", "a" * 513):
            with self.assertRaises(KaggleAuthError) as ctx:
                KaggleClient(token=token, transport=lambda *a: (200, b"[]", {}))
            self.assertNotIn(token[:20], str(ctx.exception))

    def test_sleep_jitter_chamaveis_e_espera_com_teto(self):
        with self.assertRaises(TypeError):
            client(sleep="x")
        with self.assertRaises(TypeError):
            client(jitter="x")
        for jitter, esperado in ((lambda b: 10 ** 9, 30),
                                 (lambda b: -5, 2)):
            calls, sleeps = [0], []

            def transport(*a):
                calls[0] += 1
                return (500, b"", {}) if calls[0] == 1 else (200, b"[]", {})

            c = KaggleClient(token=FAKE, transport=transport,
                             sleep=sleeps.append, jitter=jitter)
            self.assertEqual(c.list_kernels(), [])
            self.assertEqual(sleeps, [esperado])
        calls = [0]

        def transport_nan(*a):
            calls[0] += 1
            return (500, b"", {}) if calls[0] == 1 else (200, b"[]", {})

        c = KaggleClient(token=FAKE, transport=transport_nan,
                         sleep=lambda s: None, jitter=lambda b: float("nan"))
        with self.assertRaises(ValueError):
            c.list_kernels()


if __name__ == "__main__":
    unittest.main()
