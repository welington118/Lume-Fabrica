"""Regressões 2026-12-22: cobrança/pagamento/assinatura sem aprovação.

Sonda local provou que passavam sem aprovação: stripe
charges/payment_intents/subscriptions create, invoices pay,
refunds create e checkout sessions create — move dinheiro de
verdade contra a regra de custo 0. Leitura e desenvolvimento
local seguem permitidos. Só nomes fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoPagamentoStripeTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_cobranca_bloqueada(self):
        self.assert_bloqueados((
            "stripe charges create --amount 1000 --currency brl",
            "stripe charges capture ch_exemplo",
            "stripe payment_intents create --amount 1000",
            "stripe payment_intents confirm pi_exemplo",
            "stripe checkout sessions create --mode payment",
            "stripe payment_links create --line-items price_exemplo",
        ))

    def test_assinatura_fatura_bloqueadas(self):
        self.assert_bloqueados((
            "stripe subscriptions create --customer cus_exemplo",
            "stripe subscriptions cancel sub_exemplo",
            "stripe invoices create --customer cus_exemplo",
            "stripe invoices finalize in_exemplo",
            "stripe invoices pay in_exemplo",
            "stripe invoices send in_exemplo",
        ))

    def test_reembolso_repasse_bloqueados(self):
        self.assert_bloqueados((
            "stripe refunds create --charge ch_exemplo",
            "stripe payouts create --amount 1000",
            "stripe transfers create --amount 1000 --destination acct_exemplo",
            "stripe topups create --amount 1000",
        ))

    def test_credencial_persistida_bloqueada(self):
        self.assert_bloqueados((
            "stripe login",
            "stripe config --set test_mode_api_key valor-exemplo",
        ))

    def test_leitura_e_dev_local_permitidos(self):
        for command in (
            "stripe charges list",
            "stripe payment_intents retrieve pi_exemplo",
            "stripe subscriptions list",
            "stripe products list",
            "stripe listen --forward-to localhost:8000/webhook",
            "stripe trigger payment_intent.succeeded",
            "stripe logs tail",
            "stripe --help",
            "stripe login --help",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe(
                "stripe charges create --amount 1000")


if __name__ == "__main__":
    unittest.main()
