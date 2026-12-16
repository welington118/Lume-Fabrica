import unittest
import xml.etree.ElementTree as ET
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1] / "templates"


class AndroidPlatformTemplateTests(unittest.TestCase):
    def test_wear_os_manifest_and_source_are_platform_specific(self):
        project = ROOT / "wear-os"
        manifest = ET.parse(project / "app/src/main/AndroidManifest.xml").getroot()
        features = {node.attrib.get("{http://schemas.android.com/apk/res/android}name")
                    for node in manifest.findall("uses-feature")}
        self.assertIn("android.hardware.type.watch", features)
        source = (project / "app/src/main/java/com/lume/wear/MainActivity.kt").read_text(encoding="utf-8")
        self.assertIn("androidx.wear.compose.material3", source)
        self.assertIn("class MainActivity", source)
        build = (project / "app/build.gradle.kts").read_text(encoding="utf-8")
        self.assertIn("androidx.wear.compose:compose-material3:1.7.2", build)
        self.assertIn('applicationId = "com.lume.wear"', build)

    def test_android_tv_manifest_and_source_support_remote_first_tv(self):
        project = ROOT / "android-tv"
        manifest = ET.parse(project / "app/src/main/AndroidManifest.xml").getroot()
        features = {node.attrib.get("{http://schemas.android.com/apk/res/android}name"):
                    node.attrib.get("{http://schemas.android.com/apk/res/android}required")
                    for node in manifest.findall("uses-feature")}
        self.assertEqual(features.get("android.software.leanback"), "true")
        self.assertEqual(features.get("android.hardware.touchscreen"), "false")
        categories = [node.attrib.get("{http://schemas.android.com/apk/res/android}name")
                      for node in manifest.findall(".//category")]
        self.assertIn("android.intent.category.LEANBACK_LAUNCHER", categories)
        source = (project / "app/src/main/java/com/lume/tv/MainActivity.kt").read_text(encoding="utf-8")
        self.assertIn("androidx.tv.material3", source)
        build = (project / "app/build.gradle.kts").read_text(encoding="utf-8")
        self.assertIn("androidx.tv:tv-material:1.1.0", build)
        self.assertIn('applicationId = "com.lume.tv"', build)

    def test_templates_have_separate_ids_and_no_claim_of_build_validation(self):
        wear = (ROOT / "wear-os/README.md").read_text(encoding="utf-8").lower()
        tv = (ROOT / "android-tv/README.md").read_text(encoding="utf-8").lower()
        self.assertIn("not build-certified", wear)
        self.assertIn("not included", tv)
        self.assertIn("com.lume.wear", (ROOT / "wear-os/app/build.gradle.kts").read_text())
        self.assertIn("com.lume.tv", (ROOT / "android-tv/app/build.gradle.kts").read_text())


if __name__ == "__main__":
    unittest.main()
