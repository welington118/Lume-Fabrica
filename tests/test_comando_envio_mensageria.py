"""Regressões 2026-12-22: envio externo via mensageria sem aprovação.

Sonda local provou que passavam sem aprovação: aws ses send-email,
aws sns publish, aws sqs send-message, gcloud pubsub topics
publish, az eventgrid publish, twilio messages:create (SMS pago),
swaks e notmuch send — manda e-mail/SMS/notificação para terceiros
(e pode custar) só por trocar o sendmail/mail já bloqueados pela
API da nuvem. Leitura segue permitida. Só nomes fictícios, sem rede.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoEnvioMensageriaTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_aws_ses_sns_sqs_bloqueados(self):
        self.assert_bloqueados((
            "aws ses send-email --to alguem@exemplo.invalid",
            "aws sesv2 send-email --from remetente@exemplo.invalid",
            "aws ses send-raw-email --raw-message file://msg.txt",
            "aws sns publish --topic-arn arn:exemplo --message oi",
            "aws sqs send-message --queue-url fila-exemplo --message-body oi",
            "aws pinpoint send-messages --application-id exemplo",
        ))

    def test_gcloud_az_pubsub_eventgrid_bloqueados(self):
        self.assert_bloqueados((
            "gcloud pubsub topics publish topico-exemplo --message oi",
            "az eventgrid topic publish --name topico-exemplo",
            "az eventgrid domain publish --name dominio-exemplo",
        ))

    def test_twilio_swaks_notmuch_bloqueados(self):
        self.assert_bloqueados((
            "twilio api:core:messages:create --to +5500000000000 --body oi",
            "twilio api:core:calls:create --to +5500000000000",
            "swaks --to alguem@exemplo.invalid --server mail.exemplo.invalid",
            "notmuch send < msg.txt",
        ))

    def test_leitura_listagem_permitidas(self):
        for command in (
            "aws ses list-identities",
            "aws ses send-email --help",
            "aws sns list-topics",
            "aws sqs list-queues",
            "aws sqs receive-message --queue-url fila-exemplo",
            "gcloud pubsub topics list",
            "az eventgrid topic list",
            "twilio api:core:messages:list",
            "swaks --help",
            "notmuch search tag:inbox",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe(
                "aws ses send-email --to alguem@exemplo.invalid")
        with self.assertRaises(PolicyError):
            assert_command_safe("swaks --to alguem@exemplo.invalid")


if __name__ == "__main__":
    unittest.main()
