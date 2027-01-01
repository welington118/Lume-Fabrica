"""Regressões 2026-12-22: carteira cripto sem aprovação.

Sonda local provou que passavam sem aprovação: bitcoin-cli
sendtoaddress/dumpprivkey, electrum payto, monero-wallet-cli
transfer, cast send, solana transfer, near send e cardano-cli
transaction submit — transfere valor de forma irreversível,
assina/broadcast de transação ou exporta chave privada sem
revisão, só por trocar o pagamento Stripe já bloqueado pela
carteira cripto. Saldo, bloco, montar transação sem assinar,
simulação sem broadcast e --help/--version seguem permitidos.
Só endereços/nomes fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoCarteiraCriptoTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_bitcoin_electrum_monero_bloqueados(self):
        self.assert_bloqueados((
            "bitcoin-cli sendtoaddress bc1qexemplo 0.01",
            "bitcoin-cli -rpcwallet=exemplo sendmany '' '{}'",
            "bitcoin-cli dumpprivkey bc1qexemplo",
            "bitcoin-cli walletpassphrase exemplo 60",
            "litecoin-cli sendtoaddress ltc1qexemplo 0.01",
            "electrum payto bc1qexemplo 0.01",
            "electrum getprivatekeys bc1qexemplo",
            "monero-wallet-cli transfer enderecoexemplo 1.0",
            "monero-wallet-cli --command sweep_all enderecoexemplo",
        ))

    def test_ethereum_bloqueados(self):
        self.assert_bloqueados((
            "cast send 0x0000000000000000000000000000000000000001 "
            "--value 0.1ether",
            "cast wallet import exemplo",
            "cast wallet sign mensagem-exemplo",
            "forge script script/Deploy.s.sol --broadcast",
            "forge create src/Exemplo.sol:Exemplo",
            "geth account import chave-exemplo.json",
            'geth attach --exec "eth.sendTransaction({})"',
        ))

    def test_solana_near_bloqueados(self):
        self.assert_bloqueados((
            "solana transfer enderecoexemplo 1 "
            "--allow-unfunded-recipient",
            "solana --url mainnet-beta transfer enderecoexemplo 1",
            "solana program deploy programa-exemplo.so",
            "solana-keygen recover",
            "near send conta.near outra.near 1",
            "near call contrato.near metodo '{}'",
            "anchor deploy",
        ))

    def test_outras_redes_bloqueados(self):
        self.assert_bloqueados((
            "cardano-cli transaction submit --tx-file tx.signed "
            "--mainnet",
            "cardano-cli transaction sign --tx-body-file tx.raw",
            "octez-client transfer 1 from exemplo to destino",
            "goal clerk send --amount=1 --to=enderecoexemplo",
            "sui client transfer-sui --to enderecoexemplo "
            "--amount 1",
            "aptos account transfer --account enderecoexemplo "
            "--amount 1",
            "stellar contract invoke --id exemplo",
            "chia wallet send -t enderecoexemplo -a 1",
            "gaiad tx bank send exemplo destino 1uatom",
        ))

    def test_leitura_simulacao_help_permitidos(self):
        for command in (
            "bitcoin-cli getbalance",
            "bitcoin-cli getblockcount",
            "bitcoin-cli help sendtoaddress",
            "bitcoin-cli --help",
            "electrum getbalance",
            "electrum listaddresses",
            "monero-wallet-cli --version",
            "cast balance 0x0000000000000000000000000000000000000001",
            "cast --version",
            "forge script script/Deploy.s.sol",
            "forge test",
            "solana balance",
            "solana --version",
            "near view contrato.near metodo '{}'",
            "cardano-cli transaction build --tx-out exemplo+1",
            "cardano-cli query tip --mainnet",
            "octez-client get balance for exemplo",
            "goal account list",
            "sui client balance",
            "aptos account list --account enderecoexemplo",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe(
                "bitcoin-cli sendtoaddress bc1qexemplo 0.01")
        with self.assertRaises(PolicyError):
            assert_command_safe(
                "solana transfer enderecoexemplo 1")


if __name__ == "__main__":
    unittest.main()
