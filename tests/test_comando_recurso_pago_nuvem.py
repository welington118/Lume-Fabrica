"""Regressões 2026-12-22: recurso pago na nuvem sem aprovação.

Sonda local provou que passavam sem aprovação: aws ec2
run-instances / rds create-db-instance / lambda create-function,
gcloud compute/sql instances create, az vm/aks create, doctl
droplet create, hcloud server create, linode-cli/vultr-cli create
— gasto recorrente contra a regra de custo 0, mesmo sem deploy.
Leitura (describe/list/get/show) segue permitida. Só nomes
fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoRecursoPagoNuvemTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_aws_bloqueado(self):
        self.assert_bloqueados((
            "aws ec2 run-instances --image-id ami-ficticio "
            "--instance-type t3.micro",
            "aws ec2 start-instances --instance-ids i-ficticio",
            "aws rds create-db-instance "
            "--db-instance-identifier ficticio",
            "aws lambda create-function --function-name ficticio",
            "aws s3api create-bucket --bucket ficticio",
            "aws cloudformation create-stack --stack-name ficticio",
            "aws cloudformation deploy --template-file t.yml "
            "--stack-name ficticio",
        ))

    def test_gcloud_bloqueado(self):
        self.assert_bloqueados((
            "gcloud compute instances create vm-ficticia "
            "--zone us-central1-a",
            "gcloud sql instances create db-ficticio",
            "gcloud compute instances start vm-ficticia",
            "gcloud container clusters create cluster-ficticio",
        ))

    def test_az_bloqueado(self):
        self.assert_bloqueados((
            "az vm create -g ficticio -n vm-ficticia "
            "--image Ubuntu2204",
            "az aks create -g ficticio -n cluster-ficticio",
            "az vm start -g ficticio -n vm-ficticia",
            "az group create -n ficticio -l eastus",
        ))

    def test_outras_nuvens_bloqueadas(self):
        self.assert_bloqueados((
            "doctl compute droplet create web-ficticio "
            "--size s-1vcpu-1gb",
            "hcloud server create --name web-ficticio --type cx22",
            "linode-cli linodes create --label web-ficticio",
            "vultr-cli instance create --label web-ficticio",
            "openstack server create --flavor ficticio vm-ficticia",
            "oci compute instance launch --display-name ficticio",
        ))

    def test_encadeado_bloqueado(self):
        self.assert_bloqueados((
            "echo preparando && aws ec2 run-instances "
            "--image-id ami-ficticio",
            "gcloud compute instances list; "
            "az vm create -g ficticio -n vm-ficticia",
        ))

    def test_leitura_permitida_e_perigoso_bloqueado(self):
        for command in (
            "aws ec2 describe-instances",
            "aws rds describe-db-instances",
            "aws lambda list-functions",
            "aws s3 ls",
            "gcloud compute instances list",
            "gcloud sql instances describe db-ficticio",
            "gcloud projects list",
            "az vm list",
            "az vm show -g ficticio -n vm-ficticia",
            "doctl compute droplet list",
            "hcloud server list",
            "linode-cli linodes list",
            "vultr-cli instance list",
            "openstack server list",
            "oci compute instance list --compartment-id ficticio",
            "python3 -m pytest tests -q",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

        with self.assertRaises(PolicyError):
            assert_command_safe(
                "aws ec2 run-instances --image-id ami-ficticio")
        with self.assertRaises(PolicyError):
            assert_command_safe(
                "gcloud compute instances create vm-ficticia")


if __name__ == "__main__":
    unittest.main()
