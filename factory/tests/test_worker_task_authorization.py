import base64
import hashlib
import json
import sqlite3
import unittest
from datetime import datetime, timezone
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from factory.scripts.authorize_worker_for_task import (
    AuthorizationError, authorize_worker_for_task, initialize_nonce_store, issue_nonce
)
from factory.scripts.validate_worker_registry import event_digest
from factory.scripts.verify_worker_identity_challenge import canonical_payload

NOW = datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc)
WORKER = "worker-01"
TASK = {
    "schema_version": 1, "task_id": "7d7f6d7b-36ab-4f0d-9e80-8bb63f65a9f0",
    "project_id": "lume2-launcher", "task_type": "STATIC_CHECKS", "source_commit": "a"*40,
    "target": {"platform": "android", "version_track": "current_stable"},
    "issued_at": "2026-12-12T11:00:00Z", "expires_at": "2026-12-12T13:00:00Z",
    "nonce": "task-envelope-nonce-1234567890",
    "authorization_ref": "coordinator-grant:task-123",
    "limits": {"runtime_seconds": 900, "output_bytes": 10485760, "max_attempts": 2},
    "policy": {"network":"DENY","privileged_execution":False,"host_mounts":False,
               "production_secrets":False,"signing":False,"release":False,"auto_merge":False}
}

def make_inputs():
    private = Ed25519PrivateKey.generate()
    public = private.public_key()
    pem = public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")
    der = public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    fingerprint = hashlib.sha256(der).hexdigest()
    events = []
    previous = "0"*64
    for seq, event_type in enumerate(("ENROLLMENT_REQUESTED","IDENTITY_VERIFIED","PREFLIGHT_VERIFIED","ISOLATION_VERIFIED","READY_FOR_TASK"), 1):
        event = {"sequence":seq,"event_type":event_type,"actor_id":"independent-auditor",
                 "occurred_at":f"2026-12-12T11:0{seq}:00Z","subject_key_sha256":fingerprint,
                 "evidence_ref":f"evidence://worker/{seq}","evidence_sha256":hashlib.sha256(str(seq).encode()).hexdigest(),
                 "previous_event_sha256":previous}
        event["event_sha256"] = event_digest(event)
        previous = event["event_sha256"]
        events.append(event)
    registry = json.dumps({"schema_version":1,"workers":[{"worker_id":WORKER,"events":events}]}, separators=(",",":")).encode()
    policy = json.dumps({"schema_version":1,"workers":[{"worker_id":WORKER,"keys":[{
        "fingerprint_sha256":fingerprint,"status":"ACTIVE","not_before":"2026-12-12T10:00:00Z",
        "not_after":"2027-12-12T10:00:00Z"}]}]}, separators=(",",":")).encode()
    audience = f"lume-factory-task:{TASK['task_id']}:{TASK['source_commit']}"
    nonce = "N"*48
    challenge = {"schema_version":1,"worker_id":WORKER,"challenge_id":"challenge-2026-000001",
        "nonce":nonce,"audience":audience,"issued_at":"2026-12-12T11:59:00Z","expires_at":"2026-12-12T12:04:00Z",
        "public_key_pem":pem,"public_key_sha256":fingerprint,"signature":""}
    challenge["signature"] = base64.b64encode(private.sign(canonical_payload(challenge))).decode("ascii")
    return registry, policy, challenge, fingerprint, nonce

class WorkerTaskAuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.registry, self.policy, self.challenge, self.fingerprint, self.nonce = make_inputs()
        self.db = sqlite3.connect(":memory:", isolation_level=None)
        initialize_nonce_store(self.db)
        audience = f"lume-factory-task:{TASK['task_id']}:{TASK['source_commit']}"
        issue_nonce(self.db, self.nonce, WORKER, audience, "2026-12-12T12:04:00Z")
        self.pins = (hashlib.sha256(self.registry).hexdigest(), hashlib.sha256(self.policy).hexdigest())
    def authorize(self, **changes):
        challenge = dict(self.challenge)
        challenge.update(changes)
        return authorize_worker_for_task(self.registry,self.policy,challenge,TASK,self.db,*self.pins,now=NOW)
    def test_authorizes_registered_active_key_and_consumes_nonce(self):
        result = self.authorize()
        self.assertTrue(result["authorized_for_task"])
        self.assertTrue(result["nonce_consumed"])
        self.assertFalse(result["dispatch_started"])
    def test_rejects_replayed_nonce(self):
        self.authorize()
        with self.assertRaises(AuthorizationError):
            self.authorize()
    def test_rejects_unpinned_registry(self):
        with self.assertRaises(AuthorizationError):
            authorize_worker_for_task(self.registry+b" ",self.policy,self.challenge,TASK,self.db,*self.pins,now=NOW)
    def test_rejects_unpinned_key_policy(self):
        with self.assertRaises(AuthorizationError):
            authorize_worker_for_task(self.registry,self.policy+b" ",self.challenge,TASK,self.db,*self.pins,now=NOW)
    def test_rejects_wrong_task_audience(self):
        challenge = dict(self.challenge); challenge["audience"] = "other-task"
        with self.assertRaises(AuthorizationError):
            self.authorize(audience="other-task")
    def test_rejects_revoked_key(self):
        policy = json.loads(self.policy)
        policy["workers"][0]["keys"][0]["status"] = "REVOKED"
        encoded = json.dumps(policy,separators=(",",":")).encode()
        with self.assertRaises(AuthorizationError):
            authorize_worker_for_task(self.registry,encoded,self.challenge,TASK,self.db,
                self.pins[0],hashlib.sha256(encoded).hexdigest(),now=NOW)
    def test_rejects_worker_not_in_ready_registry(self):
        registry = json.loads(self.registry)
        registry["workers"][0]["events"].pop()
        # Rebuild the event chain is unnecessary: invalid/truncated ledger must fail closed.
        encoded = json.dumps(registry,separators=(",",":")).encode()
        with self.assertRaises(AuthorizationError):
            authorize_worker_for_task(encoded,self.policy,self.challenge,TASK,self.db,
                hashlib.sha256(encoded).hexdigest(),self.pins[1],now=NOW)
    def test_rejects_nonce_bound_to_another_worker(self):
        db = sqlite3.connect(":memory:",isolation_level=None); initialize_nonce_store(db)
        issue_nonce(db,self.nonce,"worker-other",f"lume-factory-task:{TASK['task_id']}:{TASK['source_commit']}","2026-12-12T12:04:00Z")
        with self.assertRaises(AuthorizationError):
            authorize_worker_for_task(self.registry,self.policy,self.challenge,TASK,db,*self.pins,now=NOW)
        db.close()

if __name__ == "__main__":
    unittest.main()
