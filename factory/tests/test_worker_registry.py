import copy
import unittest
from factory.scripts.validate_worker_registry import RegistryError, event_digest, validate_registry

def make_event(sequence, event_type, actor, previous, when):
    event={"sequence":sequence,"event_type":event_type,"actor_id":actor,"occurred_at":when,"subject_key_sha256":"a"*64,"evidence_ref":f"evidence://worker/step/{sequence}","evidence_sha256":("b" if sequence%2 else "c")*64,"previous_event_sha256":previous,"event_sha256":"0"*64}
    event["event_sha256"]=event_digest(event)
    return event

def valid_ledger():
    events=[]; prev="0"*64
    steps=[("ENROLLMENT_REQUESTED","worker-01","2026-12-12T10:00:00Z"),("IDENTITY_VERIFIED","independent-reviewer","2026-12-12T10:01:00Z"),("PREFLIGHT_VERIFIED","preflight-verifier","2026-12-12T10:02:00Z"),("ISOLATION_VERIFIED","isolation-auditor","2026-12-12T10:03:00Z"),("READY_FOR_TASK","trust-coordinator","2026-12-12T10:04:00Z")]
    for i,(kind,actor,when) in enumerate(steps,1):
        event=make_event(i,kind,actor,prev,when); events.append(event); prev=event["event_sha256"]
    return {"schema_version":1,"workers":[{"worker_id":"worker-01","events":events}]}

class WorkerRegistryTests(unittest.TestCase):
    def test_accepts_valid_event_chain_and_ready_worker(self):
        result=validate_registry(valid_ledger()); self.assertTrue(result["valid"]); self.assertEqual(result["workers"][0]["trust_state"],"READY_FOR_TASK"); self.assertTrue(result["workers"][0]["eligible_for_dispatch"]); self.assertFalse(result["authentication_performed"])
    def test_rejects_event_tampering(self):
        data=valid_ledger(); data["workers"][0]["events"][1]["actor_id"]="attacker"
        with self.assertRaises(RegistryError): validate_registry(data)
    def test_rejects_broken_previous_hash(self):
        data=valid_ledger(); data["workers"][0]["events"][2]["previous_event_sha256"]="d"*64
        with self.assertRaises(RegistryError): validate_registry(data)
    def test_rejects_identity_verification_without_enrollment(self):
        data=valid_ledger(); data["workers"][0]["events"].pop(0)
        for i,event in enumerate(data["workers"][0]["events"],1):
            event["sequence"]=i
            event["previous_event_sha256"]=("0"*64 if i==1 else data["workers"][0]["events"][i-2]["event_sha256"])
            event["event_sha256"]=event_digest(event)
        with self.assertRaises(RegistryError): validate_registry(data)
    def test_rejects_self_verified_identity(self):
        data=valid_ledger(); e=data["workers"][0]["events"][1]; e["actor_id"]="worker-01"; e["event_sha256"]=event_digest(e)
        with self.assertRaises(RegistryError): validate_registry(data)
    def test_rejects_skipped_trust_state(self):
        data=valid_ledger(); events=data["workers"][0]["events"]; events[2]["event_type"]="ISOLATION_VERIFIED"; events[2]["event_sha256"]=event_digest(events[2])
        with self.assertRaises(RegistryError): validate_registry(data)
    def test_quarantine_revokes_dispatch_eligibility(self):
        data=valid_ledger(); events=data["workers"][0]["events"]; events.append(make_event(6,"QUARANTINED","trust-coordinator",events[-1]["event_sha256"],"2026-12-12T10:05:00Z"))
        result=validate_registry(data); self.assertEqual(result["workers"][0]["trust_state"],"QUARANTINED"); self.assertFalse(result["workers"][0]["eligible_for_dispatch"])
    def test_revocation_is_terminal(self):
        data=valid_ledger(); events=data["workers"][0]["events"]; events.append(make_event(6,"REVOKED","trust-coordinator",events[-1]["event_sha256"],"2026-12-12T10:05:00Z")); events.append(make_event(7,"READY_FOR_TASK","trust-coordinator",events[-1]["event_sha256"],"2026-12-12T10:06:00Z"))
        with self.assertRaises(RegistryError): validate_registry(data)
    def test_rejects_non_monotonic_timestamps(self):
        data=valid_ledger(); e=data["workers"][0]["events"][3]; e["occurred_at"]="2026-12-12T09:59:00Z"; e["event_sha256"]=event_digest(e)
        with self.assertRaises(RegistryError): validate_registry(data)
    def test_rejects_key_fingerprint_change(self):
        data=valid_ledger(); e=data["workers"][0]["events"][2]; e["subject_key_sha256"]="d"*64; e["event_sha256"]=event_digest(e)
        with self.assertRaises(RegistryError): validate_registry(data)
    def test_rejects_duplicate_worker_ids(self):
        data=valid_ledger(); data["workers"].append(copy.deepcopy(data["workers"][0]))
        with self.assertRaises(RegistryError): validate_registry(data)

if __name__ == "__main__":
    unittest.main()
