import unittest
from datetime import datetime, timezone, timedelta
from factory.scripts.validate_control_plane_message import validate_message, MessageError

NOW=datetime(2026,12,12,12,0,0,tzinfo=timezone.utc)
def message():
    return {
      "schema_version":1,"message_id":"12345678-1234-4234-8234-123456789abc",
      "message_type":"HEARTBEAT","principal_id":"agent-01","worker_id":"worker-01",
      "issued_at":"2026-12-12T11:59:00Z","expires_at":"2026-12-12T12:01:00Z",
      "correlation_id":"abcdef12-3456-4234-8234-abcdef123456",
      "nonce":"A"*32,"payload":{"health":"ok","capabilities":["android-build"]},
      "auth":{"algorithm":"Ed25519","key_fingerprint_sha256":"a"*64,"signature":"A"*86}
    }

class ControlPlaneMessageTests(unittest.TestCase):
    def test_valid_message_is_only_structurally_valid(self):
        result=validate_message(message(),now=NOW)
        self.assertTrue(result["valid_structure"])
        self.assertFalse(result["signature_verified"])
        self.assertFalse(result["task_dispatched"])
    def test_expired_message_rejected(self):
        m=message();m["expires_at"]="2026-12-12T11:59:30Z"
        with self.assertRaises(MessageError): validate_message(m,now=NOW)
    def test_future_message_rejected(self):
        m=message();m["issued_at"]="2026-12-12T12:02:00Z"
        with self.assertRaises(MessageError): validate_message(m,now=NOW)
    def test_lifetime_over_limit_rejected(self):
        m=message();m["expires_at"]="2026-12-12T12:05:00Z"
        with self.assertRaises(MessageError): validate_message(m,now=NOW)
    def test_unsupported_message_type_rejected(self):
        m=message();m["message_type"]="RUN_SHELL"
        with self.assertRaises(MessageError): validate_message(m,now=NOW)
    def test_execution_payload_rejected(self):
        m=message();m["payload"]["command"]="echo unsafe"
        with self.assertRaises(MessageError): validate_message(m,now=NOW)
    def test_secret_payload_rejected(self):
        m=message();m["payload"]["token"]="credential"
        with self.assertRaises(MessageError): validate_message(m,now=NOW)
    def test_invalid_signature_format_rejected(self):
        m=message();m["auth"]["signature"]="not-a-signature"
        with self.assertRaises(MessageError): validate_message(m,now=NOW)
    def test_unknown_top_level_field_rejected(self):
        m=message();m["extra"]="ignored"
        with self.assertRaises(MessageError): validate_message(m,now=NOW)
    def test_naive_clock_rejected(self):
        with self.assertRaises(MessageError):
            validate_message(message(),now=datetime(2026,12,12,12,0,0))

if __name__=="__main__":
    unittest.main()
