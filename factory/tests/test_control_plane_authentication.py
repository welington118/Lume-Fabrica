import base64
import hashlib
import json
import os
import sqlite3
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from factory.scripts.authenticate_control_plane_message import (
    AuthenticationError, authenticate_and_consume, canonical_signed_bytes,
    initialize_store, issue_nonce, message_audience,
)
from factory.scripts.validate_worker_registry import event_digest

NOW = datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc)
WORKER = "worker-01"


def make_inputs():
    private = Ed25519PrivateKey.generate()
    public = private.public_key()
    pem = public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")
    der = public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    fingerprint = hashlib.sha256(der).hexdigest()
    events, previous = [], "0" * 64
    sequence = [
        ("ENROLLMENT_REQUESTED", WORKER),
        ("IDENTITY_VERIFIED", "independent-reviewer"),
        ("PREFLIGHT_VERIFIED", "preflight-verifier"),
        ("ISOLATION_VERIFIED", "isolation-auditor"),
        ("READY_FOR_TASK", "trust-coordinator"),
    ]
    for number, (event_type, actor) in enumerate(sequence, 1):
        event = {
            "sequence": number, "event_type": event_type, "actor_id": actor,
            "occurred_at": f"2026-12-12T11:0{number}:00Z",
            "subject_key_sha256": fingerprint, "evidence_ref": f"evidence://worker/{number}",
            "evidence_sha256": hashlib.sha256(str(number).encode()).hexdigest(),
            "previous_event_sha256": previous,
        }
        event["event_sha256"] = event_digest(event)
        previous = event["event_sha256"]
        events.append(event)
    registry = json.dumps({"schema_version": 1, "workers": [{"worker_id": WORKER, "events": events}]}, separators=(",", ":")).encode()
    policy = json.dumps({"schema_version": 1, "workers": [{"worker_id": WORKER, "keys": [{
        "fingerprint_sha256": fingerprint, "status": "ACTIVE",
        "not_before": "2026-12-12T10:00:00Z", "not_after": "2027-12-12T10:00:00Z"
    }]}]}, separators=(",", ":")).encode()
    bundle = {"schema_version": 1, "workers": [{
        "worker_id": WORKER, "fingerprint_sha256": fingerprint, "public_key_pem": pem
    }]}
    return private, registry, policy, bundle, fingerprint


def make_message(private, fingerprint, nonce="N" * 48, message_id="12345678-1234-4234-8234-123456789abc"):
    message = {
        "schema_version": 1, "message_id": message_id, "message_type": "HEARTBEAT",
        "principal_id": WORKER, "worker_id": WORKER,
        "issued_at": "2026-12-12T11:59:00Z", "expires_at": "2026-12-12T12:01:00Z",
        "correlation_id": "abcdef12-3456-4234-8234-abcdef123456",
        "nonce": nonce, "payload": {"health": "ok", "capabilities": ["android-build"]},
        "auth": {"algorithm": "Ed25519", "key_fingerprint_sha256": fingerprint, "signature": ""},
    }
    message["auth"]["signature"] = base64.b64encode(private.sign(canonical_signed_bytes(message))).decode("ascii")
    return message


class ControlPlaneAuthenticationTests(unittest.TestCase):
    def setUp(self):
        self.private, self.registry, self.policy, self.bundle, self.fingerprint = make_inputs()
        self.message = make_message(self.private, self.fingerprint)
        self.db = sqlite3.connect(":memory:", isolation_level=None)
        initialize_store(self.db)
        self.issue(self.db)

    def tearDown(self):
        self.db.close()

    def issue(self, db, nonce=None, message_type="HEARTBEAT", expires="2026-12-12T12:05:00Z"):
        nonce = nonce or self.message["nonce"]
        issue_nonce(db, nonce, WORKER, WORKER, message_audience(message_type, WORKER), expires)

    def verify(self, message=None, db=None, **kwargs):
        return authenticate_and_consume(message or self.message, self.registry, self.policy, self.bundle,
                                        db or self.db, now=NOW, **kwargs)

    def test_verifies_signature_and_consumes_nonce(self):
        result = self.verify()
        self.assertTrue(result["signature_verified"])
        self.assertTrue(result["nonce_consumed"])
        self.assertFalse(result["task_dispatched"])

    def test_replay_same_message_is_rejected(self):
        self.verify()
        with self.assertRaises(AuthenticationError):
            self.verify()

    def test_duplicate_message_id_with_fresh_nonce_is_rejected(self):
        self.verify()
        fresh = "F" * 48
        self.issue(self.db, nonce=fresh)
        duplicate = make_message(self.private, self.fingerprint, nonce=fresh)
        with self.assertRaisesRegex(AuthenticationError, "duplicate message_id"):
            self.verify(duplicate)

    def test_wrong_nonce_is_rejected(self):
        message = make_message(self.private, self.fingerprint, nonce="X" * 48)
        with self.assertRaisesRegex(AuthenticationError, "not issued"):
            self.verify(message)

    def test_nonce_bound_to_other_audience_is_rejected(self):
        db = sqlite3.connect(":memory:", isolation_level=None)
        initialize_store(db)
        issue_nonce(db, self.message["nonce"], WORKER, WORKER, "other-audience", "2026-12-12T12:05:00Z")
        with self.assertRaisesRegex(AuthenticationError, "not bound"):
            self.verify(db=db)
        db.close()

    def test_expired_nonce_is_rejected(self):
        db = sqlite3.connect(":memory:", isolation_level=None)
        initialize_store(db)
        issue_nonce(db, self.message["nonce"], WORKER, WORKER, message_audience("HEARTBEAT", WORKER), "2026-12-12T11:59:59Z")
        with self.assertRaisesRegex(AuthenticationError, "expired"):
            self.verify(db=db)
        db.close()

    def test_tampered_payload_invalidates_signature(self):
        message = dict(self.message)
        message["payload"] = {"health": "compromised"}
        with self.assertRaisesRegex(AuthenticationError, "signature verification"):
            self.verify(message)

    def test_nested_execution_fields_are_rejected(self):
        message = make_message(self.private, self.fingerprint, nonce="Z" * 48)
        message["payload"] = {"nested": {"command": "unsafe"}}
        message["auth"]["signature"] = base64.b64encode(self.private.sign(canonical_signed_bytes(message))).decode("ascii")
        self.issue(self.db, nonce="Z" * 48)
        with self.assertRaisesRegex(AuthenticationError, "prohibited"):
            self.verify(message)

    def test_non_ready_worker_is_rejected(self):
        registry = json.loads(self.registry)
        registry["workers"][0]["events"].pop()
        encoded = json.dumps(registry, separators=(",", ":")).encode()
        with self.assertRaisesRegex(AuthenticationError, "not independently recorded as READY_FOR_TASK"):
            authenticate_and_consume(self.message, encoded, self.policy, self.bundle, self.db, now=NOW)

    def test_revoked_key_is_rejected(self):
        policy = json.loads(self.policy)
        policy["workers"][0]["keys"][0]["status"] = "REVOKED"
        encoded = json.dumps(policy, separators=(",", ":")).encode()
        with self.assertRaisesRegex(AuthenticationError, "revoked"):
            authenticate_and_consume(self.message, self.registry, encoded, self.bundle, self.db, now=NOW)

    def test_principal_must_match_worker(self):
        message = dict(self.message)
        message["principal_id"] = "another-principal"
        message["auth"] = dict(self.message["auth"])
        message["auth"]["signature"] = base64.b64encode(self.private.sign(canonical_signed_bytes(message))).decode("ascii")
        with self.assertRaisesRegex(AuthenticationError, "principal must match"):
            self.verify(message)

    def test_coordinator_message_type_is_not_accepted(self):
        message = dict(self.message)
        message["message_type"] = "LEASE_OFFER"
        message["auth"] = dict(self.message["auth"])
        message["auth"]["signature"] = base64.b64encode(self.private.sign(canonical_signed_bytes(message))).decode("ascii")
        with self.assertRaisesRegex(AuthenticationError, "worker-originated"):
            self.verify(message)

    def test_concurrent_replay_only_one_consumer_succeeds(self):
        fd, path = tempfile.mkstemp()
        os.close(fd)
        try:
            setup = sqlite3.connect(path, isolation_level=None)
            initialize_store(setup)
            self.issue(setup)
            setup.close()
            outcomes = []
            barrier = threading.Barrier(2)
            def consume():
                connection = sqlite3.connect(path, timeout=10, isolation_level=None)
                barrier.wait()
                try:
                    self.verify(db=connection)
                    outcomes.append("accepted")
                except AuthenticationError:
                    outcomes.append("rejected")
                finally:
                    connection.close()
            threads = [threading.Thread(target=consume) for _ in range(2)]
            for thread in threads: thread.start()
            for thread in threads: thread.join()
            self.assertCountEqual(outcomes, ["accepted", "rejected"])
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
