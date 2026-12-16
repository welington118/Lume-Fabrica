import json
import unittest
from pathlib import Path

from factory.scripts.validate_agent_profiles import validate_profiles


class AgentProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parents[1]
        cls.document = json.loads((root / "knowledge" / "agent-profiles.json").read_text(encoding="utf-8"))
        catalog = json.loads((root / "knowledge" / "skill-catalog.json").read_text(encoding="utf-8"))
        cls.skill_ids = {item["id"] for item in catalog["skills"]}

    def test_profiles_are_valid_and_skills_exist(self):
        self.assertEqual(validate_profiles(self.document, self.skill_ids), [])

    def test_rejects_duplicate_profile_ids(self):
        doc = json.loads(json.dumps(self.document))
        doc["profiles"].append(dict(doc["profiles"][0]))
        self.assertTrue(any("unique" in error for error in validate_profiles(doc, self.skill_ids)))

    def test_rejects_unknown_skill(self):
        doc = json.loads(json.dumps(self.document))
        doc["profiles"][0]["required_skills"] = ["missing.skill"]
        self.assertTrue(any("unknown skills" in error for error in validate_profiles(doc, self.skill_ids)))

    def test_rejects_claimed_live_agent(self):
        doc = json.loads(json.dumps(self.document))
        doc["profiles"][0]["runtime_status"] = "available"
        self.assertTrue(any("runtime attestation" in error for error in validate_profiles(doc, self.skill_ids)))

    def test_rejects_unsafe_write_policy(self):
        doc = json.loads(json.dumps(self.document))
        doc["policy"]["write_scope"] = "**"
        self.assertTrue(any("write scope" in error for error in validate_profiles(doc, self.skill_ids)))

    def test_rejects_allowed_forbidden_overlap(self):
        doc = json.loads(json.dumps(self.document))
        doc["profiles"][0]["forbidden_actions"].append(doc["profiles"][0]["allowed_actions"][0])
        self.assertTrue(any("both allowed and forbidden" in error for error in validate_profiles(doc, self.skill_ids)))


if __name__ == "__main__":
    unittest.main()
