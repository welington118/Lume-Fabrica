import unittest
from datetime import datetime, timezone
from factory.scripts.authorize_factory_action import authorize_action, validate_policy, PolicyError

NOW=datetime(2026,12,12,tzinfo=timezone.utc)
def policy():
    return {"schema_version":1,"policy_id":"test-policy-v1",
      "principals":[
       {"principal_id":"builder-01","role":"builder","status":"ACTIVE","not_before":"2026-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z","scopes":["factory/"]},
       {"principal_id":"reviewer-01","role":"security-reviewer","status":"ACTIVE","not_before":"2026-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z","scopes":["factory/"]},
       {"principal_id":"disabled-01","role":"builder","status":"REVOKED","not_before":"2026-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z","scopes":["factory/"]}],
      "permissions":[
       {"role":"builder","action":"CREATE_DRAFT_PATCH","resource_prefix":"factory/"},
       {"role":"security-reviewer","action":"INDEPENDENT_REVIEW","resource_prefix":"factory/"}],
      "explicit_denials":["APPROVE_SECURITY_EXCEPTION"]}

class FactoryRBACtests(unittest.TestCase):
    def test_valid_policy(self):
        self.assertTrue(validate_policy(policy()))
    def test_allowed_action(self):
        result=authorize_action(policy(),"builder-01","CREATE_DRAFT_PATCH","factory/scripts/a.py",now=NOW)
        self.assertEqual(result["decision"],"ALLOW")
        self.assertFalse(result["execution_started"])
    def test_default_deny_unknown_action(self):
        self.assertEqual(authorize_action(policy(),"builder-01","RUN_COMMAND","factory/",now=NOW)["decision"],"DENY")
    def test_explicit_deny_overrides_role(self):
        self.assertEqual(authorize_action(policy(),"reviewer-01","APPROVE_SECURITY_EXCEPTION","factory/",now=NOW)["decision"],"DENY")
    def test_always_denied_merge_release_and_secrets(self):
        for action in ("MERGE","RELEASE","PUBLISH","MANAGE_SECRETS"):
            self.assertEqual(authorize_action(policy(),"builder-01",action,"factory/",now=NOW)["decision"],"DENY")
    def test_revoked_principal(self):
        self.assertEqual(authorize_action(policy(),"disabled-01","CREATE_DRAFT_PATCH","factory/",now=NOW)["decision"],"DENY")
    def test_scope_escape(self):
        self.assertEqual(authorize_action(policy(),"builder-01","CREATE_DRAFT_PATCH","main",now=NOW)["decision"],"DENY")
    def test_self_review(self):
        self.assertEqual(authorize_action(policy(),"reviewer-01","INDEPENDENT_REVIEW","factory/a",now=NOW,author_id="reviewer-01")["decision"],"DENY")
    def test_expired_principal(self):
        future=datetime(2028,1,1,tzinfo=timezone.utc)
        self.assertEqual(authorize_action(policy(),"builder-01","CREATE_DRAFT_PATCH","factory/a",now=future)["decision"],"DENY")
    def test_duplicate_principal_rejected(self):
        p=policy();p["principals"].append(dict(p["principals"][0]))
        with self.assertRaises(PolicyError): validate_policy(p)
    def test_naive_clock_rejected(self):
        with self.assertRaises(PolicyError):
            authorize_action(policy(),"builder-01","CREATE_DRAFT_PATCH","factory/a",now=datetime(2026,12,12))

if __name__=="__main__":
    unittest.main()
