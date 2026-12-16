import json
import re
import unittest
from pathlib import Path
from factory.scripts.agent_runtime_contract import validate_task, validate_patch_paths, safe_repo_path

def valid_task():
    return {
        "schema_version": 1, "task_id": "issue-123-agent-run",
        "repository": "welington118/Lume2-Launcher",
        "issue_url": "https://github.com/welington118/Lume2-Launcher/issues/123",
        "base_ref": "dev/factory-base", "base_commit": "a" * 40,
        "work_branch": "dev/agent-task-123",
        "allowed_paths": ["factory/scripts", "factory/tests"],
        "validation_profile": "factory-python",
        "sandbox": {
            "network": False, "secrets": False, "production_credentials": False,
            "writable_paths": ["factory/scripts", "factory/tests"],
            "timeout_seconds": 600
        }
    }

class AgentRuntimeContractTests(unittest.TestCase):
    def test_json_schema_path_patterns_reject_trailing_newline(self):
        schema_path = Path(__file__).resolve().parents[1] / "agents" / "agent-task.schema.json"
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        patterns = (
            schema["properties"]["allowed_paths"]["items"]["pattern"],
            schema["properties"]["sandbox"]["properties"]["writable_paths"]["items"]["pattern"],
        )
        for pattern in patterns:
            with self.subTest(pattern=pattern):
                self.assertIsNone(re.search(pattern, "factory/scripts\n"))

    def test_repo_path_grammar_matches_schema_and_rejects_host_paths(self):
        valid_paths = (
            "factory/scripts",
            "factory/file.py",
            "worker-1",
            "_private",
            "folder/a.b_c-1",
        )
        invalid_paths = (
            "/etc/passwd",
            "C:/Windows/System32",
            "D:/repo/app",
            "C:\\Windows\\System32",
            "factory/file name.py",
            "factory/a\nb.py",
            "factory/.hidden",
            "factory/trailing.",
            "factory//scripts",
            "factory/../outside",
            "factory/ação.py",
        )
        for path in valid_paths:
            with self.subTest(path=path):
                self.assertTrue(safe_repo_path(path))
        for path in invalid_paths:
            with self.subTest(path=path):
                self.assertFalse(safe_repo_path(path))

    def test_valid_task_passes(self):
        self.assertEqual(validate_task(valid_task()), [])

    def test_protected_branch_is_rejected(self):
        task = valid_task()
        task["work_branch"] = "main"
        self.assertTrue(any(i.code == "WORK_BRANCH" for i in validate_task(task)))

    def test_non_lume_repository_is_rejected(self):
        task = valid_task()
        task["repository"] = "attacker/other"
        self.assertTrue(any(i.code == "REPOSITORY_SCOPE" for i in validate_task(task)))

    def test_issue_url_must_be_same_repository(self):
        task = valid_task()
        task["issue_url"] = "https://github.com/attacker/other/issues/1"
        self.assertTrue(any(i.code == "ISSUE_SCOPE" for i in validate_task(task)))

    def test_secrets_or_network_are_rejected(self):
        task = valid_task()
        task["sandbox"]["network"] = True
        task["sandbox"]["secrets"] = True
        codes = {i.code for i in validate_task(task)}
        self.assertIn("NETWORK", codes)
        self.assertIn("CREDENTIALS", codes)

    def test_write_scope_escalation_is_rejected(self):
        task = valid_task()
        task["sandbox"]["writable_paths"] = ["."]
        self.assertTrue(any(i.code in {"WRITABLE_PATHS", "WRITE_ESCALATION"} for i in validate_task(task)))

    def test_duplicate_allowed_paths_are_rejected(self):
        task = valid_task()
        task["allowed_paths"] = ["factory/scripts", "factory/scripts"]
        self.assertTrue(any(i.code == "DUPLICATE_PATH" for i in validate_task(task)))

    def test_duplicate_writable_paths_are_rejected(self):
        task = valid_task()
        task["sandbox"]["writable_paths"] = ["factory/scripts", "factory/scripts"]
        self.assertTrue(any(i.code == "DUPLICATE_WRITABLE_PATH" for i in validate_task(task)))

    def test_patch_validator_rejects_unsafe_allowlist(self):
        issues = validate_patch_paths(["factory/scripts/file.py"], ["../"])
        self.assertTrue(any(i.code == "INVALID_ALLOWED_PATHS" for i in issues))

    def test_unknown_task_fields_are_rejected(self):
        task = valid_task()
        task["unexpected"] = True
        self.assertTrue(any(i.code == "UNKNOWN_FIELD" for i in validate_task(task)))

    def test_unknown_sandbox_fields_are_rejected(self):
        task = valid_task()
        task["sandbox"]["host_docker_socket"] = True
        self.assertTrue(any(i.code == "SANDBOX_FIELDS" for i in validate_task(task)))

    def test_boolean_schema_version_is_rejected(self):
        task = valid_task()
        task["schema_version"] = True
        self.assertTrue(any(i.code == "SCHEMA_VERSION" for i in validate_task(task)))

    def test_dot_segment_branch_is_rejected(self):
        task = valid_task()
        task["work_branch"] = "dev/../main"
        self.assertTrue(any(i.code == "WORK_BRANCH" for i in validate_task(task)))

    def test_empty_branch_segments_are_rejected(self):
        for value in ("dev//worker", "dev/worker/"):
            task = valid_task()
            task["work_branch"] = value
            self.assertTrue(any(i.code == "WORK_BRANCH" for i in validate_task(task)))

    def test_invalid_base_branch_segments_are_rejected(self):
        for value in ("dev//base", "dev/base/"):
            task = valid_task()
            task["base_ref"] = value
            self.assertTrue(any(i.code == "BASE_BRANCH" for i in validate_task(task)))

    def test_repeated_dot_branch_segment_is_rejected(self):
        task = valid_task()
        task["work_branch"] = "dev/worker..branch"
        self.assertTrue(any(i.code == "WORK_BRANCH" for i in validate_task(task)))

    def test_git_lockfile_suffix_branch_is_rejected(self):
        task = valid_task()
        task["work_branch"] = "dev/worker.lock"
        self.assertTrue(any(i.code == "WORK_BRANCH" for i in validate_task(task)))

    def test_invalid_or_mutable_base_commit_is_rejected(self):
        task = valid_task()
        task["base_commit"] = "main"
        self.assertTrue(any(i.code == "BASE_COMMIT" for i in validate_task(task)))

    def test_patch_cannot_escape_allowed_paths(self):
        issues = validate_patch_paths(["factory/scripts/new.py", ".github/workflows/release.yml"],
                                      ["factory/scripts"])
        self.assertTrue(any(i.code == "PATCH_OUT_OF_SCOPE" for i in issues))

    def test_patch_path_traversal_is_rejected(self):
        issues = validate_patch_paths(["factory/scripts/../../outside.py"], ["factory/scripts"])
        self.assertTrue(any(i.code == "UNSAFE_PATCH_PATH" for i in issues))

if __name__ == "__main__":
    unittest.main()
