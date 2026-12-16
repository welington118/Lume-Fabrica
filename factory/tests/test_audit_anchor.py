import tempfile
import unittest
from pathlib import Path
from factory.scripts.verify_audit_anchor import _connect, _checkpoint, append_event, verify_chain, ZERO

EVENT = {"event_type":"ATTEMPT_RESERVED","actor_id":"coordinator-01","subject_id":"failure-001","details":{"attempt":1}}

class AuditAnchorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = _connect(Path(self.tmp.name) / "audit.sqlite3")
        self.genesis = {"schema_version":1,"sequence":0,"head_sha256":ZERO}

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def test_append_and_verify_with_checkpoint(self):
        checkpoint = append_event(self.db, EVENT, self.genesis)
        self.assertEqual(checkpoint["sequence"], 1)
        self.assertEqual(verify_chain(self.db, checkpoint), checkpoint)

    def test_stale_checkpoint_blocks_append(self):
        checkpoint = append_event(self.db, EVENT, self.genesis)
        with self.assertRaises(ValueError):
            append_event(self.db, EVENT, self.genesis)
        self.assertEqual(_checkpoint(self.db), checkpoint)

    def test_tampered_event_is_detected(self):
        checkpoint = append_event(self.db, EVENT, self.genesis)
        self.db.execute("UPDATE audit_events SET event_json=? WHERE sequence=1", ('{"actor_id":"intruder"}',))
        with self.assertRaises(ValueError):
            verify_chain(self.db, checkpoint)

    def test_truncation_is_detected_by_external_checkpoint(self):
        checkpoint = append_event(self.db, EVENT, self.genesis)
        self.db.execute("DELETE FROM audit_events WHERE sequence=1")
        with self.assertRaises(ValueError):
            verify_chain(self.db, checkpoint)

    def test_sequence_gap_is_detected(self):
        checkpoint = append_event(self.db, EVENT, self.genesis)
        self.db.execute("UPDATE audit_events SET sequence=3 WHERE sequence=1")
        with self.assertRaises(ValueError):
            verify_chain(self.db, checkpoint)

    def test_unknown_event_type_is_rejected(self):
        event = dict(EVENT, event_type="RUN_ARBITRARY_COMMAND")
        with self.assertRaises(ValueError):
            append_event(self.db, event, self.genesis)

if __name__ == "__main__":
    unittest.main()
