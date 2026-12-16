import json
import unittest
from pathlib import Path

from factory.scripts.plan_cross_platform_work import plan

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = json.loads((ROOT / "orchestration/worker-capability-matrix.json").read_text(encoding="utf-8"))


class CrossPlatformPlacementTests(unittest.TestCase):
    def test_linux_can_be_selected_for_android_build_when_sdk_capability_is_present(self):
        task = {"target_platform": "android", "phase": "target-build", "required_capabilities": ["android-build-if-sdk-installed"]}
        result = plan(task, REGISTRY)
        linux = next(x for x in result["candidates"] if x["worker_id"] == "linux-x64")
        self.assertEqual(linux["status"], "CONDITIONAL_REQUIRES_PREFLIGHT")

    def test_android_termux_can_help_with_portable_work_but_not_claim_linux_runtime(self):
        task = {"target_platform": "linux", "phase": "static-analysis", "required_capabilities": ["portable-script-work-if-dependencies-installed"]}
        result = plan(task, REGISTRY)
        android = next(x for x in result["candidates"] if x["worker_id"] == "android-termux")
        self.assertEqual(android["status"], "CONDITIONAL_REQUIRES_PREFLIGHT")
        runtime_task = {"target_platform": "linux", "phase": "runtime-test", "required_capabilities": []}
        runtime_result = plan(runtime_task, REGISTRY)
        android_runtime = next(x for x in runtime_result["candidates"] if x["worker_id"] == "android-termux")
        self.assertEqual(android_runtime["status"], "BLOCKED")

    def test_ios_build_is_not_assigned_to_linux(self):
        task = {"target_platform": "ios", "phase": "target-build", "required_capabilities": ["apple-build-if-xcode-installed"]}
        result = plan(task, REGISTRY)
        linux = next(x for x in result["candidates"] if x["worker_id"] == "linux-x64")
        self.assertEqual(linux["status"], "BLOCKED")
        mac = next(x for x in result["candidates"] if x["worker_id"] == "macos-arm64")
        self.assertEqual(mac["status"], "CONDITIONAL_REQUIRES_PREFLIGHT")

    def test_runtime_requires_matching_target_runtime(self):
        task = {"target_platform": "windows", "phase": "runtime-test", "required_capabilities": []}
        result = plan(task, REGISTRY)
        linux = next(x for x in result["candidates"] if x["worker_id"] == "linux-x64")
        self.assertEqual(linux["status"], "BLOCKED")
        windows = next(x for x in result["candidates"] if x["worker_id"] == "windows-x64")
        self.assertEqual(windows["status"], "ELIGIBLE")

    def test_build_requires_explicit_host_target_compatibility(self):
        task = {"target_platform": "windows", "phase": "target-build", "required_capabilities": []}
        result = plan(task, REGISTRY)
        linux = next(x for x in result["candidates"] if x["worker_id"] == "linux-x64")
        android = next(x for x in result["candidates"] if x["worker_id"] == "android-device")
        windows = next(x for x in result["candidates"] if x["worker_id"] == "windows-x64")
        self.assertEqual(linux["status"], "BLOCKED")
        self.assertEqual(android["status"], "BLOCKED")
        self.assertEqual(windows["status"], "ELIGIBLE")

    def test_planner_never_claims_execution(self):
        task = {"target_platform": "android", "phase": "static-analysis", "required_capabilities": []}
        self.assertFalse(plan(task, REGISTRY)["execution_started"])


if __name__ == "__main__":
    unittest.main()
