import unittest
from factory.scripts.worker_preflight_inventory import collect_inventory

class WorkerPreflightInventoryTests(unittest.TestCase):
    def test_inventory_is_read_only_and_does_not_collect_secrets(self):
        result = collect_inventory()
        self.assertEqual(result["inventory_type"], "LOCAL_READ_ONLY_PREFLIGHT")
        self.assertFalse(result["network_contacted"])
        self.assertFalse(result["commands_executed"])
        self.assertFalse(result["secrets_collected"])
        self.assertIsNone(result["worker_identity"])

    def test_tool_records_expose_presence_only(self):
        result = collect_inventory()
        for record in result["tools"].values():
            self.assertEqual(set(record), {"available"})
            self.assertIsInstance(record["available"], bool)

    def test_sdk_environment_exposes_only_boolean_presence(self):
        result = collect_inventory()
        for value in result["sdk_environment_presence"].values():
            self.assertIsInstance(value, bool)

if __name__ == "__main__":
    unittest.main()
