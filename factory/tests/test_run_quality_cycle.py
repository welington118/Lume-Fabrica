import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from factory.scripts.run_quality_cycle import sha256_file, validate_json_tree


class QualityCycleHelpersTest(unittest.TestCase):
    def test_sha256_file_matches_standard_digest(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.txt"
            path.write_text("lume", encoding="utf-8")
            self.assertEqual(sha256_file(path), hashlib.sha256(b"lume").hexdigest())

    def test_json_tree_validator_returns_boolean_and_message(self):
        valid, message = validate_json_tree()
        self.assertIsInstance(valid, bool)
        self.assertIsInstance(message, str)
        self.assertTrue(message)


if __name__ == "__main__":
    unittest.main()
