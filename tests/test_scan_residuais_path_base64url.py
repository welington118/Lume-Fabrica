"""Residuais de path do scan/redact (2026-12-31): diretorio ilegivel
era limpo silencioso (rglob), hardlink com nome inocente nao gerava
achado e base64url/dupla codificacao escapavam. Erro de travessia e
provado por mock de os.scandir (processo roda como root, chmod 000
nao bloqueia). So valores ficticios, montados por concatenacao p/ o
auto-audit nao marcar este arquivo."""
import base64
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import (  # noqa: E402
    redact_text, scan_path_for_secrets, scan_text_for_secrets)

FAKE = "Ficticio" + "Segredo123456"
PLAIN = ("api_" + f"key={FAKE}").encode()
# '>'/'?'/'~' no valor forcam '-'/'_' cedo no base64url.
PLAIN_URL = ("api_" + "key=" + ">>>???~~~abc123").encode()


def blob(data, url, padding=True):
    fn = base64.urlsafe_b64encode if url else base64.b64encode
    text = fn(data).decode()
    return text if padding else text.rstrip("=")


class ScanResiduaisPathBase64UrlTest(unittest.TestCase):
    def assertBlobDetectadoERedigido(self, text):
        self.assertIn("base64-encoded-secret",
                      scan_text_for_secrets(text), text)
        self.assertNotIn(text, redact_text(text), text)

    def test_base64url_simples(self):
        url_blob = blob(PLAIN_URL, url=True)
        self.assertTrue("-" in url_blob or "_" in url_blob)
        self.assertBlobDetectadoERedigido(url_blob)
        self.assertBlobDetectadoERedigido(url_blob.rstrip("="))

    def test_dupla_codificacao_e_limites(self):
        inner_std = blob(PLAIN, url=False)
        inner_url = blob(PLAIN_URL, url=True)
        for text in (blob(inner_std.encode(), url=False),
                     blob(inner_std.encode(), url=True),
                     blob(inner_url.encode(), url=False),
                     blob(inner_url.encode(), url=True, padding=False)):
            self.assertBlobDetectadoERedigido(text)
        # Limites deliberados: tripla codificacao e blob acima do teto
        # de tamanho nao sao examinados.
        tripla = blob(blob(inner_std.encode(), url=False).encode(),
                      url=False)
        self.assertEqual(scan_text_for_secrets(tripla), [])
        grande = blob(PLAIN + b" " * 9000, url=False)
        self.assertEqual(scan_text_for_secrets(grande), [])

    def test_base64_sem_falso_positivo(self):
        for text in (blob(b'{"nome":"projeto","versao":3}' * 2, url=True),
                     blob(blob(b"texto comum do projeto " * 3,
                               url=False).encode(), url=True),
                     "123e4567-e89b-12d3-a456-426614174000",
                     "a1b2c3d4" * 8,
                     "nome_de_variavel_bem_comprido_aqui",
                     "dev-fabrica-combinada-escopo-a",
                     "abc+def-ghi_jkl/mno+pqr-stu_vwx"):
            self.assertEqual(scan_text_for_secrets(text), [], text)

    def test_diretorio_ilegivel_vira_scan_error(self):
        real_scandir = os.scandir

        def bloqueando(*nomes):
            def fake(path="."):
                if Path(path).name in nomes:
                    raise PermissionError(13, "ficticio", str(path))
                return real_scandir(path)
            return fake

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "proj"
            (root / "ilegivel").mkdir(parents=True)
            (root / "ilegivel" / "a.txt").write_text(
                "api_" + f"key={FAKE}")
            (root / "build" / "ilegivel").mkdir(parents=True)
            (root / "build" / "ilegivel" / ".env").write_text("X=1")
            (root / "ok.txt").write_text("texto comum")
            with mock.patch.object(os, "scandir",
                                   bloqueando("ilegivel")):
                findings = scan_path_for_secrets(root)
            paths = {(f["path"], f["kind"]) for f in findings}
            self.assertIn(("ilegivel", "scan-error"), paths)
            self.assertIn(("build/ilegivel", "scan-error"), paths)
            self.assertNotIn("ok.txt", {f["path"] for f in findings})
            self.assertFalse(any(FAKE in str(f) for f in findings))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "raizilegivel"
            root.mkdir()
            (root / "a.txt").write_text("api_" + f"key={FAKE}")
            with mock.patch.object(os, "scandir",
                                   bloqueando("raizilegivel")):
                findings = scan_path_for_secrets(root)
            self.assertEqual([f["kind"] for f in findings],
                             ["scan-error"])

    def test_hardlink_nome_inocente(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "proj"
            root.mkdir()
            fora = base / "original.bin"
            fora.write_bytes(b"\x00\x01" + FAKE.encode() + b"\x00")
            os.link(fora, root / "inocente.txt")
            real_jks = root / "real.jks"
            real_jks.write_bytes(b"\x00binario")
            os.link(real_jks, root / "inocente2.dat")
            texto = base / "texto.txt"
            texto.write_text("api_" + f"key={FAKE}\n")
            os.link(texto, root / "inocente3.txt")
            by_path = {}
            for finding in scan_path_for_secrets(root):
                self.assertNotIn(FAKE, str(finding))
                by_path.setdefault(finding["path"],
                                   []).append(finding["kind"])
            for name in ("inocente.txt", "inocente2.dat", "inocente3.txt"):
                self.assertIn("hardlink", by_path[name], name)
            self.assertIn("sensitive-file", by_path["real.jks"])
            self.assertIn("generic-secret-assignment",
                          by_path["inocente3.txt"])

    def test_hardlink_sem_falso_positivo_e_tetos(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "proj"
            root.mkdir()
            limpo = base / "limpo.txt"
            limpo.write_text("documentacao comum do projeto\n")
            os.link(limpo, root / "copia.txt")
            (root / "build").mkdir()
            (root / ".git" / "objects").mkdir(parents=True)
            binario = base / "binario.bin"
            binario.write_bytes(b"\x00\x02\x03")
            os.link(binario, root / "build" / "artefato.bin")
            os.link(binario, root / ".git" / "objects" / "objeto")
            (root / "solo.bin").write_bytes(b"\x00\x04\x05")
            self.assertEqual(scan_path_for_secrets(root), [])
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "proj"
            root.mkdir()
            origem = base / "origem.bin"
            origem.write_bytes(b"\x00\x06")
            for i in range(5):
                os.link(origem, root / f"link{i}.bin")
            findings = scan_path_for_secrets(root)
            self.assertEqual(
                sum(1 for f in findings if f["kind"] == "hardlink"), 1)
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "proj"
            root.mkdir()
            for i in range(55):
                origem = base / f"origem{i}.bin"
                origem.write_bytes(b"\x00" + bytes([i]))
                os.link(origem, root / f"arquivo{i:02d}.bin")
            findings = scan_path_for_secrets(root)
            self.assertEqual(
                sum(1 for f in findings if f["kind"] == "hardlink"), 50)
            self.assertTrue(any(
                f["kind"] == "scan-truncated"
                and "hardlink" in f.get("detail", "")
                for f in findings))

    def test_symlink_loop_e_auto_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.txt").symlink_to(root / "b.txt")
            (root / "b.txt").symlink_to(root / "a.txt")
            kinds = [f["kind"] for f in scan_path_for_secrets(root)]
            self.assertIn("scan-error", kinds)
        self.assertEqual(
            scan_text_for_secrets(Path(__file__).read_text()), [])


if __name__ == "__main__":
    unittest.main()
