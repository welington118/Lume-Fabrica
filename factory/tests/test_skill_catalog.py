import json
import unittest
from pathlib import Path

from factory.scripts.validate_skill_catalog import validate_catalog


class SkillCatalogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = Path(__file__).resolve().parents[1] / "knowledge" / "skill-catalog.json"
        cls.catalog = json.loads(path.read_text(encoding="utf-8"))

    def test_repository_catalog_is_valid(self):
        self.assertEqual(validate_catalog(self.catalog), [])

    def test_rejects_unprotected_write_policy(self):
        catalog = json.loads(json.dumps(self.catalog))
        catalog["policy"]["write_scope"] = "**"
        self.assertTrue(any("write_scope" in error for error in validate_catalog(catalog)))

    def test_rejects_secret_access(self):
        catalog = json.loads(json.dumps(self.catalog))
        catalog["policy"]["secrets_allowed"] = True
        self.assertTrue(any("secrets_allowed" in error for error in validate_catalog(catalog)))

    def test_rejects_paid_services(self):
        catalog = json.loads(json.dumps(self.catalog))
        catalog["policy"]["paid_services_allowed"] = True
        self.assertTrue(any("paid_services_allowed" in error for error in validate_catalog(catalog)))

    def test_rejects_paid_api(self):
        catalog = json.loads(json.dumps(self.catalog))
        catalog["policy"]["paid_api_allowed"] = True
        self.assertTrue(any("paid_api_allowed" in error for error in validate_catalog(catalog)))

    def test_rejects_mandatory_subscription(self):
        catalog = json.loads(json.dumps(self.catalog))
        catalog["policy"]["mandatory_subscription_allowed"] = True
        self.assertTrue(any("mandatory_subscription_allowed" in error for error in validate_catalog(catalog)))

    def test_rejects_unapproved_license_model(self):
        catalog = json.loads(json.dumps(self.catalog))
        catalog["policy"]["allowed_technology_models"].append("monthly_saas")
        self.assertTrue(any("allowed_technology_models" in error for error in validate_catalog(catalog)))

    def test_rejects_malformed_allowed_technology_models_without_crashing(self):
        catalog = json.loads(json.dumps(self.catalog))
        catalog["policy"]["allowed_technology_models"] = [{"not": "hashable"}]
        errors = validate_catalog(catalog)
        self.assertTrue(any("allowed_technology_models" in error for error in errors))

    def test_rejects_duplicate_license_evidence_entries(self):
        catalog = json.loads(json.dumps(self.catalog))
        catalog["policy"]["required_license_evidence"].append(
            catalog["policy"]["required_license_evidence"][0]
        )
        errors = validate_catalog(catalog)
        self.assertTrue(any("required_license_evidence" in error for error in errors))

    def test_rejects_available_skill_without_evidence(self):
        catalog = json.loads(json.dumps(self.catalog))
        catalog["skills"][0]["evidence"] = []
        self.assertTrue(any("require evidence" in error for error in validate_catalog(catalog)))

    def test_rejects_unattested_sandbox_skill(self):
        catalog = json.loads(json.dumps(self.catalog))
        catalog["skills"].append({
            "id": "runtime.fake_sandbox", "category": "runtime", "status": "available",
            "capability": "pretend sandbox", "execution": "sandbox", "cost": "zero",
            "network": False, "external_code_transfer": False, "source": "test",
            "evidence": ["claim only"], "limitations": ["not real"]
        })
        self.assertTrue(any("runtime attestation" in error for error in validate_catalog(catalog)))

    def test_rejects_duplicate_ids(self):
        catalog = json.loads(json.dumps(self.catalog))
        catalog["skills"].append(dict(catalog["skills"][0]))
        self.assertTrue(any("duplicate skill id" in error for error in validate_catalog(catalog)))

    def test_rejects_boolean_catalog_version(self):
        catalog = json.loads(json.dumps(self.catalog))
        catalog["catalog_version"] = True
        self.assertTrue(any("catalog_version" in error for error in validate_catalog(catalog)))

    def test_rejects_non_string_status_without_crashing(self):
        catalog = json.loads(json.dumps(self.catalog))
        catalog["skills"][0]["status"] = []
        self.assertTrue(any(".status is invalid" in error for error in validate_catalog(catalog)))

    def test_rejects_non_string_execution_without_crashing(self):
        catalog = json.loads(json.dumps(self.catalog))
        catalog["skills"][0]["execution"] = {}
        self.assertTrue(any(".execution is invalid" in error for error in validate_catalog(catalog)))


if __name__ == "__main__":
    unittest.main()
