import json
import unittest
from pathlib import Path

from factory.scripts.validate_unified_project import validate

ROOT = Path(__file__).resolve().parents[1]


class UnifiedProjectManifestTests(unittest.TestCase):
    def setUp(self):
        self.manifest = json.loads((ROOT / "projects/unified-example.json").read_text(encoding="utf-8"))

    def test_example_manifest_is_valid(self):
        self.assertEqual(validate(self.manifest), [])

    def test_duplicate_platform_is_rejected(self):
        self.manifest["platform_targets"].append(dict(self.manifest["platform_targets"][0]))
        self.assertTrue(any("duplicate platform_id" in error for error in validate(self.manifest)))

    def test_exactly_one_primary_is_required(self):
        self.manifest["platform_targets"][0]["role"] = "secondary"
        self.assertTrue(any("exactly one primary" in error for error in validate(self.manifest)))

    def test_release_automation_must_remain_disabled(self):
        self.manifest["delivery_policy"]["release_automation"] = True
        self.assertTrue(any("delivery_policy" in error for error in validate(self.manifest)))


if __name__ == "__main__":
    unittest.main()
