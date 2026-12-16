import unittest
from copy import deepcopy
from factory.scripts.validate_execution_contracts import ContractError, validate_artifact_handoff, validate_task_envelope

TASK={
 "schema_version":1,"task_id":"7d7f6d7b-36ab-4f0d-9e80-8bb63f65a9f0","project_id":"lume2-launcher","task_type":"UNIT_TESTS","source_commit":"a"*40,
 "target":{"platform":"android","version_track":"current_stable"},"issued_at":"2026-12-12T12:00:00Z","expires_at":"2026-12-12T13:00:00Z",
 "nonce":"nonce_value_1234567890","authorization_ref":"coordinator-grant:task-123",
 "limits":{"runtime_seconds":900,"output_bytes":10485760,"max_attempts":2},
 "policy":{"network":"DENY","privileged_execution":False,"host_mounts":False,"production_secrets":False,"signing":False,"release":False,"auto_merge":False}
}
HANDOFF={
 "schema_version":1,"handoff_id":"e4c8ebdb-efc5-4f24-9408-f4ec9d8d4b51","task_id":TASK["task_id"],"worker_id":"worker-linux-01","source_commit":"a"*40,
 "outcome":"SUCCEEDED","verification_status":"PENDING_INDEPENDENT_REVIEW","created_at":"2026-12-12T12:30:00Z",
 "artifacts":[{"logical_path":"reports/unit-tests.xml","sha256":"b"*64,"size_bytes":2048,"media_type":"application/xml"}],"evidence":["ci://run/12345"]
}

class ExecutionContractsTests(unittest.TestCase):
 def test_valid_task_envelope(self): self.assertTrue(validate_task_envelope(TASK)["valid"])
 def test_task_rejects_invalid_time_window(self):
  item=deepcopy(TASK); item["expires_at"]=item["issued_at"]
  with self.assertRaises(ContractError): validate_task_envelope(item)
 def test_task_rejects_privilege_or_secret_access(self):
  item=deepcopy(TASK); item["policy"]["production_secrets"]=True
  with self.assertRaises(ContractError): validate_task_envelope(item)
 def test_task_rejects_wrong_type_values_without_crashing(self):
  item=deepcopy(TASK); item["task_type"]=[]
  with self.assertRaises(ContractError): validate_task_envelope(item)
 def test_task_rejects_arbitrary_command(self):
  item=deepcopy(TASK); item["command"]="echo unsafe"
  with self.assertRaises(ContractError): validate_task_envelope(item)
 def test_valid_handoff_remains_pending_review(self):
  result=validate_artifact_handoff(HANDOFF); self.assertTrue(result["valid"])
  self.assertEqual(result["verification_status"],"PENDING_INDEPENDENT_REVIEW")
 def test_handoff_rejects_wrong_outcome_type_without_crashing(self):
  item=deepcopy(HANDOFF); item["outcome"]=[]
  with self.assertRaises(ContractError): validate_artifact_handoff(item)
 def test_handoff_rejects_self_approval(self):
  item=deepcopy(HANDOFF); item["verification_status"]="APPROVED"
  with self.assertRaises(ContractError): validate_artifact_handoff(item)
 def test_handoff_rejects_path_traversal(self):
  item=deepcopy(HANDOFF); item["artifacts"][0]["logical_path"]="../outside.txt"
  with self.assertRaises(ContractError): validate_artifact_handoff(item)
 def test_handoff_rejects_windows_path_separator(self):
  item=deepcopy(HANDOFF); item["artifacts"][0]["logical_path"]="reports\\\\escape.txt"
  with self.assertRaises(ContractError): validate_artifact_handoff(item)
 def test_handoff_rejects_invalid_hash(self):
  item=deepcopy(HANDOFF); item["artifacts"][0]["sha256"]="not-a-hash"
  with self.assertRaises(ContractError): validate_artifact_handoff(item)
 def test_handoff_rejects_secret_material_fields(self):
  item=deepcopy(HANDOFF); item["worker_credentials"]="should-not-be-here"
  with self.assertRaises(ContractError): validate_artifact_handoff(item)

if __name__=="__main__": unittest.main()
