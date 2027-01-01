"""Regressões 2026-12-22: concessão de acesso/identidade sem aprovação.

Sonda local provou que passavam sem aprovação: IAM AWS (criar
usuário/chave, anexar política, política de bucket), gcloud/az
(binding de papel, service account/chave, service principal),
kubectl (clusterrolebinding/serviceaccount/secret/token), banco
(GRANT/REVOKE, CREATE/ALTER/DROP USER/ROLE, createUser, ACL
SETUSER) e geração de chave SSH. Leitura segue permitida.
Só nomes fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoConcessaoAcessoTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_aws_iam_bloqueado(self):
        self.assert_bloqueados((
            "aws iam create-user --user-name exemplo",
            "aws iam attach-user-policy --user-name exemplo "
            "--policy-arn arn:aws:iam::aws:policy/AdministratorAccess",
            "aws iam create-access-key --user-name exemplo",
            "aws iam add-user-to-group --user-name exemplo "
            "--group-name administradores",
            "aws s3api put-bucket-policy --bucket exemplo "
            "--policy file://politica.json",
        ))

    def test_gcloud_az_bloqueados(self):
        self.assert_bloqueados((
            "gcloud projects add-iam-policy-binding projeto-exemplo "
            "--member=user:exemplo@exemplo.invalid --role=roles/owner",
            "gcloud iam service-accounts keys create chave.json "
            "--iam-account=exemplo@projeto.iam.gserviceaccount.com",
            "gcloud iam service-accounts create exemplo",
            "az role assignment create "
            "--assignee exemplo@exemplo.invalid --role Owner",
            "az ad sp create-for-rbac --name exemplo",
        ))

    def test_kubectl_bloqueado(self):
        self.assert_bloqueados((
            "kubectl create clusterrolebinding exemplo "
            "--clusterrole=cluster-admin --user=exemplo",
            "kubectl create rolebinding exemplo --role=admin "
            "--user=exemplo",
            "kubectl create serviceaccount exemplo",
            "kubectl create secret generic exemplo "
            "--from-literal=chave=curta",
            "kubectl create token exemplo",
        ))

    def test_banco_bloqueado(self):
        self.assert_bloqueados((
            'psql -c "GRANT ALL PRIVILEGES ON DATABASE exemplo '
            'TO usuario"',
            'psql -c "REVOKE ALL ON DATABASE exemplo FROM usuario"',
            "mysql -e \"CREATE USER 'exemplo'@'%' "
            "IDENTIFIED BY 'ficticia'\"",
            'psql -c "ALTER USER exemplo WITH SUPERUSER"',
            "mongosh --eval \"db.createUser({user:'exemplo',"
            "pwd:'curta',roles:['root']})\"",
            "redis-cli ACL SETUSER exemplo on '>ficticia' allcommands",
        ))

    def test_chave_ssh_bloqueada(self):
        self.assert_bloqueados((
            "ssh-keygen -t ed25519 -f ~/.ssh/id_exemplo",
            "ssh-keygen",
        ))

    def test_leitura_permitida_e_perigoso_bloqueado(self):
        for command in (
            "aws iam list-users",
            "aws iam get-user --user-name exemplo",
            "gcloud projects get-iam-policy projeto-exemplo",
            "az role assignment list",
            "kubectl get clusterrolebindings",
            "kubectl get serviceaccounts",
            'psql -c "SELECT 1"',
            "ssh-keygen -l -f ~/.ssh/id_exemplo.pub",
            "ssh-keygen --help",
            "python3 -m pytest tests -q",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

        with self.assertRaises(PolicyError):
            assert_command_safe(
                "aws iam create-user --user-name exemplo")
        with self.assertRaises(PolicyError):
            assert_command_safe(
                "kubectl create serviceaccount exemplo")


if __name__ == "__main__":
    unittest.main()
