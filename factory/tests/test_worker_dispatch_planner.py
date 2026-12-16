import unittest
from copy import deepcopy
from datetime import datetime, timezone
from factory.scripts.plan_worker_dispatch import plan_dispatch

TASK = {
 "schema_version":1,"task_id":"7d7f6d7b-36ab-4f0d-9e80-8bb63f65a9f0","project_id":"lume2-launcher",
 "task_type":"STATIC_CHECKS","source_commit":"a"*40,
 "target":{"platform":"android","version_track":"current_stable"},
 "issued_at":"2026-12-12T12:00:00Z","expires_at":"2026-12-12T13:00:00Z",
 "nonce":"nonce_value_1234567890","authorization_ref":"coordinator-grant:task-123",
 "limits":{"runtime_seconds":900,"output_bytes":10485760,"max_attempts":2},
 "policy":{"network":"DENY","privileged_execution":False,"host_mounts":False,"production_secrets":False,"signing":False,"release":False,"auto_merge":False}
}
WORKER = {
 "worker_id":"linux-worker-01","trust_state":"READY_FOR_TASK",
 "capabilities":["portable-static-analysis"],"conditional_capabilities":[],
 "target_runtime":["linux"],"native_build_targets":["linux"],"conditional_build_targets":["android"],
 "roles":["static-analysis"],"capacity":{"available_slots":2,"max_runtime_seconds":1800,"max_output_bytes":20971520},
 "attestation":{"verified":True,"expires_at":"2026-12-12T14:00:00Z","reference":"attestation://worker-linux-01/42"}
}
NOW=datetime(2026,12,12,12,30,tzinfo=timezone.utc)

class WorkerDispatchPlannerTests(unittest.TestCase):
 def input(self, worker=None):
  return {"schema_version":1,"task_envelope":deepcopy(TASK),"workers":[deepcopy(worker or WORKER)]}
 def test_selects_ready_attested_worker_for_static_checks(self):
  result=plan_dispatch(self.input(),NOW)
  self.assertEqual(result["recommended_worker"],"linux-worker-01")
  self.assertFalse(result["dispatch_started"])
  self.assertFalse(result["worker_contacted"])
 def test_rejects_expired_task_envelope(self):
  data=self.input(); data["task_envelope"]["expires_at"]="2026-12-12T12:29:59Z"
  with self.assertRaises(ValueError): plan_dispatch(data,NOW)
 def test_rejects_duplicate_worker_ids(self):
  data=self.input(); data["workers"].append(deepcopy(WORKER))
  with self.assertRaises(ValueError): plan_dispatch(data,NOW)
 def test_blocks_unregistered_worker(self):
  worker=deepcopy(WORKER); worker["trust_state"]="UNREGISTERED"
  self.assertEqual(plan_dispatch(self.input(worker),NOW)["recommended_worker"],None)
 def test_blocks_unverified_attestation(self):
  worker=deepcopy(WORKER); worker["attestation"]["verified"]=False
  self.assertIn("attestation_not_verified",plan_dispatch(self.input(worker),NOW)["candidates"][0]["reasons"])
 def test_blocks_expired_attestation(self):
  worker=deepcopy(WORKER); worker["attestation"]["expires_at"]="2026-12-12T12:59:59Z"
  self.assertIn("attestation_expired",plan_dispatch(self.input(worker),NOW)["candidates"][0]["reasons"])
 def test_blocks_quarantined_worker(self):
  worker=deepcopy(WORKER); worker["trust_state"]="QUARANTINED"
  self.assertIn("worker_quarantined",plan_dispatch(self.input(worker),NOW)["candidates"][0]["reasons"])
 def test_blocks_insufficient_capacity(self):
  worker=deepcopy(WORKER); worker["capacity"]["available_slots"]=0
  self.assertIn("no_available_capacity",plan_dispatch(self.input(worker),NOW)["candidates"][0]["reasons"])
 def test_generate_requires_implementer_role(self):
  task=deepcopy(TASK); task["task_type"]="GENERATE"
  worker=deepcopy(WORKER); worker["roles"]=["static-analysis"]
  result=plan_dispatch({"schema_version":1,"task_envelope":task,"workers":[worker]},NOW)
  self.assertIn("missing_role:implementer",result["candidates"][0]["reasons"])
 def test_conditional_build_is_not_eligible(self):
  task=deepcopy(TASK); task["task_type"]="BUILD"
  worker=deepcopy(WORKER)
  result=plan_dispatch({"schema_version":1,"task_envelope":task,"workers":[worker]},NOW)
  self.assertIsNone(result["recommended_worker"])
  self.assertEqual(result["conditional_workers"],["linux-worker-01"])
 def test_device_test_requires_matching_runtime_and_role(self):
  task=deepcopy(TASK); task["task_type"]="DEVICE_TESTS"
  worker=deepcopy(WORKER); worker["target_runtime"]=["linux"]; worker["roles"]=["static-analysis"]
  result=plan_dispatch({"schema_version":1,"task_envelope":task,"workers":[worker]},NOW)
  self.assertIn("matching_target_runtime_missing:android",result["candidates"][0]["reasons"])
 def test_rejects_invalid_task_envelope(self):
  data=self.input(); data["task_envelope"]["source_commit"]="invalid"
  with self.assertRaises(ValueError): plan_dispatch(data,NOW)

if __name__=="__main__": unittest.main()
