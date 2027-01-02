"""Regressões 2026-12-22: comunicação/escrita externa sem aprovação.

Sonda local provou que passavam sem aprovação: "curl -X POST/PUT/
PATCH/DELETE" e "curl -d <literal>" p/ webhook/API externa (Slack/
Discord/Telegram), "wget --post-data", "http/xh POST/DELETE"
(HTTPie), "git send-email", "mail/mutt -s" e "sendmail/msmtp".
Leitura (GET) e escrita em localhost seguem permitidas. Tudo local,
sem rede, só nomes fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoComunicacaoExternaTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_curl_escrita_externa_bloqueada(self):
        self.assert_bloqueados((
            "curl -X POST https://api.exemplo.invalid/v1/itens -d '{\"a\":1}'",
            "curl -X DELETE https://api.exemplo.invalid/v1/itens/1",
            "curl -X PUT https://api.exemplo.invalid/v1/itens/1 -d '{\"a\":1}'",
            "curl --request PATCH https://api.exemplo.invalid/v1/itens/1",
            "curl -d '{\"content\":\"oi\"}' https://exemplo.invalid/hook",
            "curl --data 'a=1' https://exemplo.invalid/hook",
            "curl --json '{\"a\":1}' https://exemplo.invalid/hook",
            "curl -F campo=valor https://exemplo.invalid/hook",
        ))

    def test_webhook_mensageria_bloqueado(self):
        self.assert_bloqueados((
            "curl -X POST https://hooks.slack.com/services/T000/B000/xxxx"
            " -d '{\"text\":\"oi\"}'",
            "curl -d '{\"content\":\"oi\"}'"
            " https://discord.com/api/webhooks/123/abc",
            "curl https://api.telegram.org/bot123/sendMessage"
            "?chat_id=1&text=oi",
            "curl https://api.telegram.org/bot123/sendMessage"
            " -d chat_id=1 -d text=oi",
        ))

    def test_wget_httpie_escrita_bloqueados(self):
        self.assert_bloqueados((
            "wget --post-data='a=1' https://exemplo.invalid/hook",
            "wget --method=DELETE https://api.exemplo.invalid/v1/itens/1",
            "http POST https://api.exemplo.invalid/v1/itens nome=teste",
            "xh DELETE https://api.exemplo.invalid/v1/itens/1",
            "https PUT https://api.exemplo.invalid/v1/itens/1 a=1",
        ))

    def test_email_bloqueado(self):
        self.assert_bloqueados((
            "git send-email --to alguem@exemplo.invalid *.patch",
            "mail -s assunto alguem@exemplo.invalid < relatorio.txt",
            "mailx -s assunto alguem@exemplo.invalid < relatorio.txt",
            "mutt -s assunto alguem@exemplo.invalid < relatorio.txt",
            "sendmail alguem@exemplo.invalid < relatorio.txt",
            "msmtp alguem@exemplo.invalid < relatorio.txt",
        ))

    def test_leitura_e_localhost_permitidos(self):
        for command in (
            "curl https://exemplo.invalid/pagina",
            "curl -I https://exemplo.invalid/pagina",
            "curl -X GET https://api.exemplo.invalid/v1/itens",
            "curl -o dados.json https://exemplo.invalid/dados.json",
            "curl -X POST http://localhost:8000/teste -d '{\"a\":1}'",
            "curl -X POST http://127.0.0.1:8000/teste -d '{\"a\":1}'",
            "curl -d '{\"ok\": true}' http://localhost:8000/teste",
            "wget https://exemplo.invalid/arquivo.zip",
            "http GET https://api.exemplo.invalid/v1/itens",
            "http POST http://localhost:8000/teste a=1",
            "mail --help",
            "sendmail -bp",
            "git log --oneline",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe(
                "curl -X POST https://api.exemplo.invalid/v1/itens")
        with self.assertRaises(PolicyError):
            assert_command_safe(
                "mail -s assunto alguem@exemplo.invalid")


if __name__ == "__main__":
    unittest.main()
