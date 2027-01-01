"""Regressões 2026-12-22: deploy/infra destrutiva sem aprovação.

Sonda local provou que passavam sem aprovação: "terraform apply",
"terraform destroy", "kubectl delete/apply", "helm upgrade",
"vercel --prod", "fly deploy", "pulumi up", "serverless deploy",
"aws s3 rm --recursive" e "gcloud/az ... delete" — publicação/gasto
e destruição remota sem volta simples. Leitura, plan, preview e
dry-run seguem permitidos. Tudo local, sem rede.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoDeployInfraTest(unittest.TestCase):
    def test_terraform_kubectl_helm_bloqueados(self):
        for command in (
            "terraform apply -auto-approve",
            "terraform -chdir=infra destroy",
            "tofu apply",
            "kubectl delete namespace ficticio",
            "kubectl -n ficticio delete deployment app",
            "kubectl apply -f k8s/",
            "helm upgrade app chart/",
            "helm install app chart/",
            "helm uninstall app",
            "helm rollback app 1",
        ):
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_deploy_plataformas_bloqueado(self):
        for command in (
            "vercel --prod",
            "vercel deploy --prod",
            "vercel",
            "netlify deploy --prod",
            "fly deploy",
            "flyctl deploy",
            "railway up",
            "pulumi up --yes",
            "pulumi destroy",
            "serverless deploy",
            "sls remove",
            "eb deploy",
            "gcloud run deploy app --source .",
            "gcloud app deploy",
        ):
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_delete_nuvem_bloqueado(self):
        for command in (
            "aws s3 rm s3://ficticio --recursive",
            "aws s3 rm s3://ficticio/arquivo.txt",
            "aws s3 rb s3://ficticio --force",
            "aws rds delete-db-instance --db-instance-identifier ficticio",
            "aws ec2 terminate-instances --instance-ids i-ficticio",
            "gcloud projects delete ficticio",
            "gcloud sql instances delete ficticio",
            "az group delete -n ficticio",
            "az webapp delete -n ficticio -g ficticio",
        ):
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_leitura_plan_dry_run_permitidos(self):
        for command in (
            "terraform plan",
            "terraform validate",
            "terraform fmt -check",
            "kubectl get pods",
            "kubectl describe deployment app",
            "kubectl apply -f k8s/ --dry-run=client",
            "helm template app chart/",
            "helm lint chart/",
            "helm upgrade app chart/ --dry-run",
            "vercel ls",
            "vercel build",
            "netlify build",
            "fly status",
            "pulumi preview",
            "serverless package",
            "serverless print",
            "aws s3 ls",
            "gcloud projects list",
            "gcloud run services list",
            "az group list",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe("terraform apply")
        with self.assertRaises(PolicyError):
            assert_command_safe("kubectl delete namespace ficticio")


if __name__ == "__main__":
    unittest.main()
