import tempfile
import unittest
from pathlib import Path
from factory.scripts.repair_attempt_ledger import reserve_attempt

def request(**updates):
    data = {
        "schema_version": 1, "failure_id": "android-compile-ledger-test",
        "attempt_number": 1, "max_attempts": 2,
        "baseline_commit": "a" * 40, "evidence_sha256": "b" * 64,
        "diagnosis": {"classification": "SOURCE_OR_TEST_FAILURE", "status": "DIAGNOSIS_ONLY", "repair_plan_allowed": True},
        "allowed_paths": ["factory/scripts/example.py"],
        "targeted_test_ids": ["test:compile-unit"],
        "regression_suite_ids": ["suite:factory-regression"],
        "independent_verifier": {"verifier_id": "reviewer-01", "role": "independent-reviewer"}
    }
    data.update(updates)
    return data

class RepairAttemptLedgerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ledger = Path(self.tmp.name) / "attempts.sqlite3"

    def tearDown(self):
        self.tmp.cleanup()

    def test_first_attempt_reserved_atomically(self):
        result = reserve_attempt(request(), self.ledger)
        self.assertEqual(result["ledger_reservation"]["reservation_status"], "RESERVED")
        self.assertFalse(result["execution_started"])

    def test_replay_of_first_attempt_is_rejected(self):
        reserve_attempt(request(), self.ledger)
        with self.assertRaises(ValueError):
            reserve_attempt(request(), self.ledger)

    def test_second_attempt_is_allowed_once(self):
        reserve_attempt(request(), self.ledger)
        second = request(attempt_number=2)
        result = reserve_attempt(second, self.ledger)
        self.assertEqual(result["attempt_number"], 2)
        with self.assertRaises(ValueError):
            reserve_attempt(second, self.ledger)

    def test_third_attempt_is_rejected(self):
        reserve_attempt(request(), self.ledger)
        reserve_attempt(request(attempt_number=2), self.ledger)
        with self.assertRaises(ValueError):
            reserve_attempt(request(attempt_number=3), self.ledger)

    def test_baseline_cannot_change_between_attempts(self):
        reserve_attempt(request(), self.ledger)
        with self.assertRaises(ValueError):
            reserve_attempt(request(attempt_number=2, baseline_commit="c" * 40), self.ledger)

    def test_evidence_digest_cannot_change_between_attempts(self):
        reserve_attempt(request(), self.ledger)
        with self.assertRaises(ValueError):
            reserve_attempt(request(attempt_number=2, evidence_sha256="d" * 64), self.ledger)

    def test_cannot_skip_first_attempt(self):
        with self.assertRaises(ValueError):
            reserve_attempt(request(attempt_number=2), self.ledger)

if __name__ == "__main__":
    unittest.main()
