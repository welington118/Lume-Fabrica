import unittest
from datetime import date
from factory.scripts.validate_skill_registry import validate_registry


def valid_skill(**overrides):
    skill = {
        "id": "sample-skill", "version": "1.0.0", "description": "Test fixture",
        "platforms": ["linux"], "capabilities": ["test"],
        "license_spdx": "MIT", "source_url": "https://example.org/project",
        "release_tag": "v1.0.0", "source_commit": "a" * 40,
        "verified_at": "2026-12-01", "evidence_urls": ["https://example.org/license"],
        "compatibility": {"python": "3.12"},
        "security_review": {"reviewed": True, "result": "approved"},
        "tests": ["python -m unittest"], "execution": {
            "entrypoint": "tools/run.py", "network": False,
            "secret_access": False, "write_scope": ["build/reports"]
        }, "status": "AVAILABLE"
    }
    skill.update(overrides)
    return skill


class SkillRegistryTests(unittest.TestCase):
    def registry(self, skills):
        return {"schema_version": 1, "policy_version": "2026-12-12", "skills": skills}

    def errors(self, skill):
        return validate_registry(self.registry([skill]), today=date(2026, 12, 12))

    def test_empty_registry_is_valid(self):
        self.assertEqual(validate_registry(self.registry([]), today=date(2026, 12, 12)), [])

    def test_valid_skill_passes(self):
        self.assertEqual(self.errors(valid_skill()), [])

    def test_missing_spdx_is_rejected(self):
        self.assertTrue(any("SPDX" in e for e in self.errors(valid_skill(license_spdx=""))))

    def test_unknown_spdx_identifier_is_rejected(self):
        self.assertTrue(any("SPDX" in e for e in self.errors(valid_skill(license_spdx="MADE-UP-LICENSE"))))

    def test_mutable_or_unpinned_source_is_rejected(self):
        self.assertTrue(any("immutable" in e for e in self.errors(valid_skill(source_commit="main"))))

    def test_unknown_or_missing_compatibility_is_rejected(self):
        self.assertTrue(any("compatibility" in e for e in self.errors(valid_skill(compatibility={}))))
        
    def test_stale_verification_is_rejected(self):
        self.assertTrue(any("older than" in e for e in self.errors(valid_skill(verified_at="2026-01-01"))))

    def test_path_traversal_is_rejected(self):
        self.assertTrue(any("entrypoint" in e for e in self.errors(valid_skill(execution={
            "entrypoint": "../escape.py", "network": False, "secret_access": False, "write_scope": []
        }))))

    def test_windows_style_path_is_rejected(self):
        self.assertTrue(any("entrypoint" in e for e in self.errors(valid_skill(execution={
            "entrypoint": "..\\\\escape.py", "network": False, "secret_access": False, "write_scope": []
        }))))

    def test_network_or_secret_access_is_rejected(self):
        execution = {"entrypoint": "tools/run.py", "network": True, "secret_access": True, "write_scope": []}
        errors = self.errors(valid_skill(execution=execution))
        self.assertTrue(any("network" in e for e in errors))
        self.assertTrue(any("secret_access" in e for e in errors))

    def test_available_requires_security_approval(self):
        self.assertTrue(any("AVAILABLE is forbidden" in e for e in self.errors(valid_skill(
            security_review={"reviewed": False, "result": "review_required"}
        ))))

    def test_duplicate_ids_are_rejected(self):
        errors = validate_registry(self.registry([valid_skill(), valid_skill()]), today=date(2026, 12, 12))
        self.assertTrue(any("duplicate id" in e for e in errors))


if __name__ == "__main__":
    unittest.main()
