import base64
import hashlib
import unittest
from datetime import datetime, timezone
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from factory.scripts.verify_worker_identity_challenge import ChallengeError, canonical_payload, verify_challenge

NOW=datetime(2026,12,12,12,0,0,tzinfo=timezone.utc)
NONCE="N"*48
AUDIENCE="lume-factory-worker-enrollment"

def make_challenge():
    private=Ed25519PrivateKey.generate()
    public=private.public_key()
    pem=public.public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")
    der=public.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    challenge={"schema_version":1,"worker_id":"worker-01","challenge_id":"challenge-2026-000001","nonce":NONCE,"audience":AUDIENCE,"issued_at":"2026-12-12T11:59:00Z","expires_at":"2026-12-12T12:04:00Z","public_key_pem":pem,"public_key_sha256":hashlib.sha256(der).hexdigest(),"signature":""}
    challenge["signature"]=base64.b64encode(private.sign(canonical_payload(challenge))).decode("ascii")
    return challenge

class WorkerIdentityChallengeTests(unittest.TestCase):
    def test_accepts_valid_ed25519_proof(self):
        result=verify_challenge(make_challenge(),NONCE,AUDIENCE,now=NOW)
        self.assertTrue(result["signature_verified"])
        self.assertFalse(result["dispatch_authorized"])
    def test_rejects_tampered_payload(self):
        data=make_challenge(); data["worker_id"]="worker-evil"
        with self.assertRaises(ChallengeError): verify_challenge(data,NONCE,AUDIENCE,now=NOW)
    def test_rejects_wrong_nonce(self):
        with self.assertRaises(ChallengeError): verify_challenge(make_challenge(),"X"*48,AUDIENCE,now=NOW)
    def test_rejects_wrong_audience(self):
        with self.assertRaises(ChallengeError): verify_challenge(make_challenge(),NONCE,"other-service",now=NOW)
    def test_rejects_expired_challenge(self):
        with self.assertRaises(ChallengeError): verify_challenge(make_challenge(),NONCE,AUDIENCE,now=datetime(2026,12,13,tzinfo=timezone.utc))
    def test_rejects_future_challenge(self):
        data=make_challenge(); data["issued_at"]="2026-12-12T12:01:00Z"
        with self.assertRaises(ChallengeError): verify_challenge(data,NONCE,AUDIENCE,now=NOW)
    def test_rejects_key_fingerprint_mismatch(self):
        data=make_challenge(); data["public_key_sha256"]="f"*64
        with self.assertRaises(ChallengeError): verify_challenge(data,NONCE,AUDIENCE,now=NOW)
    def test_rejects_non_ed25519_key(self):
        from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey
        private=Ed448PrivateKey.generate(); public=private.public_key()
        data=make_challenge()
        data["public_key_pem"]=public.public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")
        der=public.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
        data["public_key_sha256"]=hashlib.sha256(der).hexdigest()
        with self.assertRaises(ChallengeError): verify_challenge(data,NONCE,AUDIENCE,now=NOW)
    def test_rejects_excessive_lifetime(self):
        data=make_challenge(); data["expires_at"]="2026-12-12T12:10:00Z"
        with self.assertRaises(ChallengeError): verify_challenge(data,NONCE,AUDIENCE,now=NOW)
    def test_rejects_bad_signature(self):
        data=make_challenge(); data["signature"]=base64.b64encode(b"x"*64).decode("ascii")
        with self.assertRaises(ChallengeError): verify_challenge(data,NONCE,AUDIENCE,now=NOW)

if __name__=="__main__":
    unittest.main()
