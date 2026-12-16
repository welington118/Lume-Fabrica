import json
import unittest
from pathlib import Path
from unittest.mock import patch

from factory.scripts.validate_os_catalog import validate
from factory.scripts.monitor_official_os_sources import check_source

ROOT = Path(__file__).resolve().parents[1]


class CatalogValidationTests(unittest.TestCase):
    def setUp(self):
        self.catalog = json.loads((ROOT / "catalog/os-version-catalog.json").read_text(encoding="utf-8"))
        self.sources = json.loads((ROOT / "catalog/official-os-sources.json").read_text(encoding="utf-8"))

    def test_seed_catalog_is_structurally_valid(self):
        self.assertEqual(validate(self.catalog, self.sources), [])

    def test_unknown_source_is_rejected(self):
        self.catalog["records"][0]["source_id"] = "invented-source"
        self.assertTrue(any("source_id does not exist" in e for e in validate(self.catalog, self.sources)))

    def test_duplicate_ids_are_rejected(self):
        self.catalog["records"].append(dict(self.catalog["records"][0]))
        self.assertTrue(any("duplicate record id" in e for e in validate(self.catalog, self.sources)))

    def test_preview_is_explicitly_marked(self):
        preview = [r for r in self.catalog["records"] if r["channel"] == "preview"]
        self.assertTrue(preview)
        self.assertTrue(all("beta" in r["id"] or "preview" in r["id"] for r in preview))


class SourceMonitorTests(unittest.TestCase):
    @patch("factory.scripts.monitor_official_os_sources.urllib.request.urlopen")
    def test_source_monitor_hashes_successful_response(self, mocked):
        class Response:
            status = 200
            headers = {"Content-Type": "text/html"}
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self, limit): return b"official documentation fixture"
            def geturl(self): return "https://vendor.example/docs"
        mocked.return_value = Response()
        result = check_source({"id": "fixture", "url": "https://vendor.example/docs"})
        self.assertEqual(result["status"], "AVAILABLE")
        self.assertEqual(len(result["sha256"]), 64)

    @patch("factory.scripts.monitor_official_os_sources.urllib.request.urlopen")
    def test_source_monitor_reports_unreachable(self, mocked):
        from urllib.error import URLError
        mocked.side_effect = URLError("offline")
        result = check_source({"id": "fixture", "url": "https://vendor.example/docs"})
        self.assertEqual(result["status"], "UNREACHABLE")


if __name__ == "__main__":
    unittest.main()
