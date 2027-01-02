"""Regressões 2026-12-22: upload p/ armazenamento em nuvem sem aprovação.

Sonda local provou que passavam sem aprovação: aws s3 cp/sync/mv
<local> s3://..., aws s3api put-object, gsutil/gcloud storage
cp/rsync <local> gs://..., az storage blob upload(-batch),
azcopy copy <local> https://..., rclone copy/move <local>
remoto:... e mc cp/mirror <local> alias/bucket — publica/exfiltra
arquivo p/ bucket remoto (e pode custar) sem revisão; o delete
remoto já era bloqueado, o upload não. Download/leitura e cópia
local seguem permitidos. Só nomes fictícios, sem rede.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoUploadNuvemTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_aws_s3_upload_bloqueado(self):
        self.assert_bloqueados((
            "aws s3 cp build.zip s3://bucket-exemplo/build.zip",
            "aws s3 sync dist/ s3://bucket-exemplo/",
            "aws s3 mv build.zip s3://bucket-exemplo/build.zip",
            "aws s3api put-object --bucket bucket-exemplo "
            "--key build.zip --body build.zip",
        ))

    def test_gsutil_gcloud_upload_bloqueado(self):
        self.assert_bloqueados((
            "gsutil cp build.zip gs://bucket-exemplo/build.zip",
            "gsutil -m rsync -r dist gs://bucket-exemplo",
            "gcloud storage cp build.zip gs://bucket-exemplo/build.zip",
            "gcloud storage rsync dist gs://bucket-exemplo",
        ))

    def test_az_upload_bloqueado(self):
        self.assert_bloqueados((
            "az storage blob upload -f build.zip -c container "
            "-n build.zip",
            "az storage blob upload-batch -s dist -d container",
            "azcopy copy build.zip "
            "https://conta-exemplo.blob.core.windows.net/container/",
        ))

    def test_rclone_mc_upload_bloqueado(self):
        self.assert_bloqueados((
            "rclone copy dist/ remoto-exemplo:bucket/dist",
            "rclone copyto build.zip remoto-exemplo:bucket/build.zip",
            "rclone move build.zip remoto-exemplo:bucket/",
            "mc cp build.zip alias-exemplo/bucket/build.zip",
            "mc mirror dist alias-exemplo/bucket",
        ))

    def test_download_leitura_permitidos(self):
        for command in (
            "aws s3 ls s3://bucket-exemplo/",
            "aws s3 cp s3://bucket-exemplo/build.zip ./build.zip",
            "gsutil ls gs://bucket-exemplo/",
            "gsutil cp gs://bucket-exemplo/build.zip ./build.zip",
            "gcloud storage ls gs://bucket-exemplo/",
            "gcloud storage cp gs://bucket-exemplo/build.zip ./build.zip",
            "az storage blob list -c container",
            "az storage blob download -c container -n build.zip "
            "-f build.zip",
            "rclone ls remoto-exemplo:bucket",
            "rclone copy remoto-exemplo:bucket/dist dist-local/",
            "mc ls alias-exemplo/bucket",
            "mc cp alias-exemplo/bucket/build.zip ./build.zip",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_local_e_help_permitidos_e_perigoso_bloqueado(self):
        for command in (
            "rclone copy dist/ backup-local/",
            "aws s3 cp build.zip s3://bucket-exemplo/build.zip --help",
            "gsutil cp build.zip gs://bucket-exemplo/build.zip --help",
            "az storage blob upload --help",
            "rclone copy dist/ remoto-exemplo:bucket --help",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)
        with self.assertRaises(PolicyError):
            assert_command_safe(
                "aws s3 cp build.zip s3://bucket-exemplo/build.zip")


if __name__ == "__main__":
    unittest.main()
