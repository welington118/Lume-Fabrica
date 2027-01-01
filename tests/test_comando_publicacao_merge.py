"""Regressões 2026-12-22: publicação/merge/secret sem aprovação.

Sonda local provou que passavam sem aprovação: "gh release create",
"gh pr merge", "gh repo delete", "gh secret set", "gh api -X DELETE",
"npm publish", "twine upload", "docker push", "firebase deploy" e
"./gradlew publishRelease" — tudo proibido sem autorização expressa.
Leitura/preparação local segue permitida. Tudo local, sem rede.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoPublicacaoMergeTest(unittest.TestCase):
    def test_gh_publicacao_merge_secret_bloqueado(self):
        for command in (
            "gh release create v1.0.0",
            "gh release delete v1.0.0",
            "gh release upload v1.0.0 app.apk",
            "gh release edit v1.0.0 --draft=false",
            "gh pr merge 99 --squash",
            "gh repo delete ficticio/app",
            "gh secret set TOKEN_FICTICIO",
            "gh secret delete TOKEN_FICTICIO",
            "gh api -X DELETE repos/ficticio/app",
            "gh api --method=DELETE repos/ficticio/app",
            "gh api repos/ficticio/app/pulls/1/merge -X PUT",
        ):
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_publicadores_bloqueados(self):
        for command in (
            "npm publish",
            "pnpm publish --access public",
            "yarn npm publish",
            "twine upload dist/*",
            "python3 -m twine upload dist/*",
            "cargo publish",
            "docker push ficticio/app:latest",
            "docker buildx build --push -t ficticio/app .",
            "firebase deploy",
            "firebase hosting:channel:deploy teste",
            "fastlane supply",
            "./gradlew publishRelease",
            "./gradlew :app:publishToMavenCentral",
            "gradle publishPlugins",
        ):
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_leitura_e_preparo_local_permitidos(self):
        for command in (
            "gh release view v1.0.0",
            "gh release list",
            "gh release download v1.0.0",
            "gh pr create --draft --title teste",
            "gh pr view 99",
            "gh pr checks 99",
            "gh repo view ficticio/app",
            "gh secret list",
            "gh api repos/ficticio/app",
            "npm pack",
            "npm test",
            "docker build -t ficticio/app .",
            "docker pull ficticio/app:latest",
            "firebase emulators:start",
            "./gradlew assembleDebug",
            "./gradlew testDebugUnitTest",
            "./gradlew publishToMavenLocal",
            "twine check dist/*",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe("gh release create v1.0.0")
        with self.assertRaises(PolicyError):
            assert_command_safe("npm publish")


if __name__ == "__main__":
    unittest.main()
