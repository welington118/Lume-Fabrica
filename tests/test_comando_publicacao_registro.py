"""Regressões 2026-12-22: publicação em registro fora do docker push.

Sonda local provou que passavam sem aprovação: podman/buildah push,
skopeo copy/delete, crane copy/delete, oras push, helm push e
jfrog rt upload/delete — publica imagem/artefato ou apaga do
registro sem revisão só por trocar a CLI. Leitura e download
seguem permitidos. Só nomes fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoPublicacaoRegistroTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_push_equivalentes_bloqueados(self):
        self.assert_bloqueados((
            "podman push ficticio/app:latest",
            "buildah push ficticio/app:latest",
            "buildah manifest push ficticio/app:latest",
            "nerdctl push ficticio/app:latest",
            "docker manifest push ficticio/app:latest",
        ))

    def test_skopeo_crane_bloqueados(self):
        self.assert_bloqueados((
            "skopeo copy docker://ficticio/app docker://outro/app",
            "skopeo delete docker://ficticio/app:latest",
            "crane copy ficticio/app outro/app",
            "crane delete ficticio/app:latest",
            "regctl image copy ficticio/app outro/app",
        ))

    def test_oras_helm_bloqueados(self):
        self.assert_bloqueados((
            "oras push ficticio/app:latest arquivo.txt",
            "helm push chart.tgz oci://ficticio/charts",
            "pack build ficticio/app --publish",
        ))

    def test_jfrog_bloqueado(self):
        self.assert_bloqueados((
            "jfrog rt upload app.jar ficticio/",
            "jfrog rt delete ficticio/app.jar",
            "jf rt move ficticio/a.jar ficticio/b.jar",
        ))

    def test_imagetools_bloqueado(self):
        self.assert_bloqueados((
            "docker buildx imagetools create -t ficticio/app:latest "
            "ficticio/app:amd64",
        ))

    def test_leitura_download_permitidos_e_perigoso_bloqueado(self):
        for command in (
            "podman images",
            "podman pull ficticio/app:latest",
            "skopeo inspect docker://ficticio/app",
            "skopeo list-tags docker://ficticio/app",
            "crane ls ficticio/app",
            "oras discover ficticio/app:latest",
            "helm show chart chart.tgz",
            "helm package chart/",
            "jfrog rt search ficticio/",
            "docker manifest inspect ficticio/app:latest",
            "podman push --help",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)
        with self.assertRaises(PolicyError):
            assert_command_safe("podman push ficticio/app:latest")


if __name__ == "__main__":
    unittest.main()
