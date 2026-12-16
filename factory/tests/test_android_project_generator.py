import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from generate_android_project import GenerationError, generate, load_manifest


class AndroidProjectGeneratorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.template = self.root / "template"
        self.template.mkdir()
        (self.template / "app").mkdir()
        (self.template / "app" / "build.gradle.kts").write_text(
            'namespace = "__APPLICATION_ID__"\nminSdk = __MIN_SDK__\n', encoding="utf-8"
        )
        self.manifest = self.root / "manifest.json"
        self.data = {
            "project_id": "weather-app", "application_id": "org.example.weather",
            "display_name": "Weather App", "min_sdk": 26, "target_sdk": 36
        }
        self.manifest.write_text(json.dumps(self.data), encoding="utf-8")
        self.output = self.root / "out"

    def tearDown(self):
        self.tmp.cleanup()

    def test_generate_renders_project_values(self):
        dest = generate(self.manifest, self.template, self.output)
        content = (dest / "app" / "build.gradle.kts").read_text(encoding="utf-8")
        self.assertIn("org.example.weather", content)
        self.assertIn("minSdk = 26", content)

    def test_existing_destination_is_never_overwritten(self):
        dest = self.output / "weather-app"
        dest.mkdir(parents=True)
        marker = dest / "keep.txt"
        marker.write_text("keep", encoding="utf-8")
        with self.assertRaises(GenerationError):
            generate(self.manifest, self.template, self.output)
        self.assertEqual(marker.read_text(encoding="utf-8"), "keep")

    def test_invalid_package_is_rejected(self):
        invalid = dict(self.data, application_id="../../unsafe")
        self.manifest.write_text(json.dumps(invalid), encoding="utf-8")
        with self.assertRaises(GenerationError):
            load_manifest(self.manifest)

    def test_xml_sensitive_app_name_is_escaped(self):
        invalid = dict(self.data, display_name='A&B "Weather"')
        self.manifest.write_text(json.dumps(invalid), encoding="utf-8")
        template_file = self.template / "app" / "label.xml"
        template_file.write_text('<label name="__APP_NAME__"/>', encoding="utf-8")
        dest = generate(self.manifest, self.template, self.output)
        rendered = (dest / "app" / "label.xml").read_text(encoding="utf-8")
        self.assertIn("A&amp;B &quot;Weather&quot;", rendered)


if __name__ == "__main__":
    unittest.main()
