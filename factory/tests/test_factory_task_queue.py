import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from factory_task_queue import QueueError, TaskQueue


class TaskQueueTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.queue = TaskQueue(Path(self.tmp.name) / "queue")

    def tearDown(self):
        self.tmp.cleanup()

    def test_enqueue_and_claim(self):
        task_id = self.queue.enqueue("STATIC_CHECKS", {"project_id": "demo-app", "description": "lint"})
        item = self.queue.claim("worker-a", 60)
        self.assertEqual(item["task_id"], task_id)
        self.assertEqual(item["state"], "RUNNING")
        self.assertEqual(item["attempts"], 1)

    def test_rejects_arbitrary_command_payload(self):
        with self.assertRaises(QueueError):
            self.queue.enqueue("BUILD_DEBUG", {"project_id": "demo-app", "command": "rm -rf /"})

    def test_rejects_unknown_task_type(self):
        with self.assertRaises(QueueError):
            self.queue.enqueue("RUN_SHELL", {"project_id": "demo-app"})

    def test_success_requires_report_hash(self):
        task_id = self.queue.enqueue("UNIT_TESTS", {"project_id": "demo-app"})
        item = self.queue.claim("worker-a", 60)
        with self.assertRaises(QueueError):
            self.queue.finish(task_id, "worker-a", item["lease"]["claim_id"], "SUCCEEDED")

    def test_finish_requires_matching_lease(self):
        task_id = self.queue.enqueue("UNIT_TESTS", {"project_id": "demo-app"})
        item = self.queue.claim("worker-a", 60)
        with self.assertRaises(QueueError):
            self.queue.finish(task_id, "worker-b", item["lease"]["claim_id"], "FAILED")

    def test_finish_records_report_hash(self):
        task_id = self.queue.enqueue("UNIT_TESTS", {"project_id": "demo-app"})
        item = self.queue.claim("worker-a", 60)
        digest = "a" * 64
        self.queue.finish(task_id, "worker-a", item["lease"]["claim_id"], "SUCCEEDED", digest)
        record = self.queue.list_tasks()[0]
        self.assertEqual(record["state"], "SUCCEEDED")
        self.assertEqual(record["result"]["report_sha256"], digest)

    def test_claim_returns_none_when_empty(self):
        self.assertIsNone(self.queue.claim("worker-a", 60))


if __name__ == "__main__":
    unittest.main()
