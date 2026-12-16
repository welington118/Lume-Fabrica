import json
import tempfile
import unittest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from factory_controller import (
    FactoryError, init_project, load_project, record_evidence,
    status, transition, validate_manifest,
)


class FactoryControllerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "state"
        self.manifest = Path(self.tmp.name) / "manifest.json"
        self.data = {
            "schema_version": 1, "project_id": "sample-app",
            "application_id": "org.example.sample", "platform": "android",
            "min_sdk": 26, "target_sdk": 36,
            "source_branch": "recovery/lume2-0.9.697-source-import",
            "release_automation": False,
            "initial_tasks": ["static-checks", "unit-tests"],
        }
        self.manifest.write_text(json.dumps(self.data), encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_manifest_accepts_valid_android_project(self):
        self.assertEqual(validate_manifest(self.data), [])

    def test_manifest_rejects_release_automation(self):
        invalid = dict(self.data, release_automation=True)
        self.assertTrue(any("release_automation" in e for e in validate_manifest(invalid)))

    def test_manifest_rejects_boolean_sdk_values(self):
        invalid = dict(self.data, min_sdk=True)
        self.assertTrue(any("min_sdk" in e for e in validate_manifest(invalid)))

    def test_manifest_rejects_duplicate_tasks(self):
        invalid = dict(self.data, initial_tasks=["build", "build"])
        self.assertTrue(any("duplicadas" in e for e in validate_manifest(invalid)))

    def test_init_creates_isolated_project_record(self):
        path = init_project(self.root, self.manifest)
        self.assertTrue(path.exists())
        self.assertEqual(status(self.root, "sample-app")["task_counts"]["NOT_STARTED"], 2)

    def test_status_reads_nested_project_record(self):
        init_project(self.root, self.manifest)
        result = status(self.root, "sample-app")
        self.assertEqual(result["project_id"], "sample-app")
        self.assertEqual(result["task_counts"]["NOT_STARTED"], 2)

    def test_transition_works_after_project_initialization(self):
        init_project(self.root, self.manifest)
        transition(self.root, "sample-app", "static-checks", "READY", "preparado")
        self.assertEqual(status(self.root, "sample-app")["tasks"][0]["state"], "READY")

    def test_duplicate_project_is_rejected(self):
        init_project(self.root, self.manifest)
        with self.assertRaises(FactoryError):
            init_project(self.root, self.manifest)

    def test_invalid_project_id_is_rejected(self):
        invalid = dict(self.data, project_id="../escape")
        self.manifest.write_text(json.dumps(invalid), encoding="utf-8")
        with self.assertRaises(FactoryError):
            init_project(self.root, self.manifest)

    def test_transition_requires_evidence_before_pass(self):
        init_project(self.root, self.manifest)
        transition(self.root, "sample-app", "static-checks", "READY", "preparado")
        transition(self.root, "sample-app", "static-checks", "RUNNING", "iniciado")
        with self.assertRaises(FactoryError):
            transition(self.root, "sample-app", "static-checks", "PASSED", "sem relatório")

    def test_transition_records_history(self):
        init_project(self.root, self.manifest)
        transition(self.root, "sample-app", "static-checks", "READY", "preparado")
        _, record = load_project(self.root, "sample-app")
        self.assertEqual(record["tasks"][0]["history"][0]["to"], "READY")

    def test_invalid_transition_is_rejected(self):
        init_project(self.root, self.manifest)
        with self.assertRaises(FactoryError):
            transition(self.root, "sample-app", "static-checks", "PASSED", "pular fases")

    def test_evidence_records_sha256(self):
        init_project(self.root, self.manifest)
        evidence = Path(self.tmp.name) / "report.txt"
        evidence.write_text("resultado", encoding="utf-8")
        digest = record_evidence(self.root, "sample-app", "static-checks", "test_report", evidence)
        self.assertEqual(len(digest), 64)
        self.assertEqual(status(self.root, "sample-app")["evidence_count"], 1)

    def test_evidence_rejects_unknown_task(self):
        init_project(self.root, self.manifest)
        evidence = Path(self.tmp.name) / "report.txt"
        evidence.write_text("resultado", encoding="utf-8")
        with self.assertRaises(FactoryError):
            record_evidence(self.root, "sample-app", "missing-task", "log", evidence)


if __name__ == "__main__":
    unittest.main()
