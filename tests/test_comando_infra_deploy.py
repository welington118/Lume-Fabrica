"""Regressões 2026-12-22: deploy/destruição de infra sem aprovação.

Sonda local provou que passavam sem aprovação: ansible-playbook
(aplica em hosts reais), vagrant/minikube/kind destroy/delete,
sam/cdk/wrangler deploy (e cdk destroy), az webapp up, argocd sync,
flux reconcile, heroku apps:destroy/ps:scale, mutação kubectl
(scale/drain/rollout restart/set/patch/edit) e nerdctl volume rm.
Leitura/preparação local segue permitida. Só nomes fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoInfraDeployTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_automacao_e_ambientes_bloqueados(self):
        self.assert_bloqueados((
            "ansible-playbook site.yml",
            "ansible-playbook -i inventario.ini deploy.yml",
            "ansible servidores -m shell -a 'systemctl restart app'",
            "vagrant destroy -f",
            "minikube delete",
            "kind delete cluster --name exemplo",
        ))

    def test_deploy_cloud_bloqueado(self):
        self.assert_bloqueados((
            "sam deploy --guided",
            "sam delete --stack-name exemplo",
            "cdk deploy",
            "cdk destroy",
            "wrangler deploy",
            "wrangler publish",
            "az webapp up --name exemplo",
            "argocd app sync exemplo",
            "flux reconcile kustomization exemplo",
        ))

    def test_heroku_bloqueado(self):
        self.assert_bloqueados((
            "heroku apps:destroy exemplo --confirm exemplo",
            "heroku ps:scale web=0",
            "heroku ps:stop web",
            "heroku ps:restart web",
        ))

    def test_kubectl_mutacao_bloqueada(self):
        self.assert_bloqueados((
            "kubectl scale deployment exemplo --replicas=0",
            "kubectl scale deployment exemplo --replicas=3",
            "kubectl drain node-exemplo --ignore-daemonsets",
            "kubectl rollout restart deployment/exemplo",
            "kubectl rollout undo deployment/exemplo",
            "kubectl set image deployment/exemplo app=exemplo:1",
            "kubectl patch deployment exemplo -p '{}'",
            "kubectl edit deployment exemplo",
        ))

    def test_nerdctl_bloqueado(self):
        self.assert_bloqueados((
            "nerdctl volume rm dados",
            "nerdctl volume prune -f",
            "nerdctl system prune -a --volumes",
        ))

    def test_leitura_e_preparo_permitidos_e_perigoso_bloqueado(self):
        for command in (
            "ansible-playbook --check site.yml",
            "ansible-playbook --syntax-check site.yml",
            "ansible localhost -m ping",
            "vagrant status",
            "minikube status",
            "kind get clusters",
            "sam build",
            "sam validate",
            "cdk synth",
            "cdk diff",
            "wrangler whoami",
            "az webapp list",
            "argocd app get exemplo",
            "flux get kustomizations",
            "heroku ps",
            "kubectl get pods",
            "kubectl rollout status deployment/exemplo",
            "kubectl rollout history deployment/exemplo",
            "nerdctl volume ls",
            "python3 -m pytest tests -q",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

        with self.assertRaises(PolicyError):
            assert_command_safe("cdk deploy")
        with self.assertRaises(PolicyError):
            assert_command_safe(
                "kubectl scale deployment exemplo --replicas=0")


if __name__ == "__main__":
    unittest.main()
