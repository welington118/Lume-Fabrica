"""Mock-only tests: no aider/opencode binary is installed or executed."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

from lume_fabrica.executors import (
    AiderExecutor, ExecutionRequest, ExecutionStatus, IsolationProof,
    MockExecutor, MockOutcome, OpenCodeExecutor, make_executor, run_gated)
from lume_fabrica.models import ApprovalStatus, Project, TaskStatus
from lume_fabrica.store import Store


class FakeRunner:
    def __init__(self, returncode=0, stdout="", stderr="", timeout=False):
        self.calls = []
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr
        self.timeout = timeout

    def __call__(self, argv, cwd, timeout, env=None):
        self.calls.append((argv, cwd, timeout, env))
        if self.timeout:
            raise subprocess.TimeoutExpired(argv, timeout, output="parcial")
        return subprocess.CompletedProcess(argv, self.returncode,
                                           self.stdout, self.stderr)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = Store(self.root / "fabrica.db")
        self.store.add_project(Project(
            id="p", name="P", repository="welington118/Lume-Fabrica",
            authorized_branch="dev", local_path=str(self.root)))
        self.task_id = self.store.create_task(
            project_id="p", agent_id="kotlin-java", title="Implementar",
            kind="implement", max_attempts=2)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def request(self, **kw):
        return ExecutionRequest(task_id=self.task_id, instruction="corrigir X",
                                workdir=str(self.root), **{"current_branch":"dev/fabrica-local","target_branch":"dev/fabrica-local",**kw})


class ApprovalFlowTest(Base):
    def test_approve_returns_task_to_pending_and_is_single_use(self):
        approval_id = self.store.request_approval(
            self.task_id, "execute", payload={"a": 1})
        self.assertEqual(self.store.get_task(self.task_id).status,
                         TaskStatus.WAITING_APPROVAL)
        # Idempotent re-request: same id, no duplicate pending approval.
        self.assertEqual(approval_id, self.store.request_approval(
            self.task_id, "execute", payload={"a": 1}))

        decided = self.store.decide_approval(
            approval_id, "approve", decided_by="Welington")
        self.assertEqual(decided.status, ApprovalStatus.APPROVED)
        self.assertEqual(self.store.get_task(self.task_id).status,
                         TaskStatus.PENDING)
        # Bound to the exact payload; a different payload is not approved.
        self.assertIsNone(self.store.find_approved(
            self.task_id, "execute", {"a": 2}))
        found = self.store.find_approved(self.task_id, "execute", {"a": 1})
        self.assertEqual(found.id, approval_id)
        self.store.consume_approval(approval_id)
        self.assertIsNone(self.store.find_approved(
            self.task_id, "execute", {"a": 1}))
        with self.assertRaises(ValueError):  # cannot decide twice
            self.store.decide_approval(approval_id, "approve",
                                       decided_by="Welington")

    def test_reject_blocks_task_and_requires_reason_and_decider(self):
        approval_id = self.store.request_approval(self.task_id, "publish")
        with self.assertRaises(ValueError):
            self.store.decide_approval(approval_id, "reject", decided_by="W")
        with self.assertRaises(ValueError):
            self.store.decide_approval(approval_id, "reject",
                                       decided_by=" ", reason="não")
        decided = self.store.decide_approval(
            approval_id, "reject", decided_by="Welington",
            reason="sem evidência de teste")
        self.assertEqual(decided.status, ApprovalStatus.REJECTED)
        task = self.store.get_task(self.task_id)
        self.assertEqual(task.status, TaskStatus.BLOCKED)
        self.assertEqual(task.error, "sem evidência de teste")

    def test_retry_resets_attempts_but_cap_blocks_loop(self):
        for expected_retry in (1, 2, 3):
            approval_id = self.store.request_approval(
                self.task_id, "execute", payload={"a": 1})
            decided = self.store.decide_approval(
                approval_id, "retry", decided_by="Welington",
                reason="corrigir e tentar de novo")
            self.assertEqual(decided.status, ApprovalStatus.RETRY_REQUESTED)
            self.assertEqual(decided.retry_count, expected_retry)
            task = self.store.get_task(self.task_id)
            self.assertEqual((task.status, task.attempts),
                             (TaskStatus.PENDING, 0))
        # 4th identical retry hits the cap even though it is a new approval.
        approval_id = self.store.request_approval(
            self.task_id, "execute", payload={"a": 1})
        decided = self.store.decide_approval(
            approval_id, "retry", decided_by="Welington", reason="de novo")
        self.assertEqual(decided.status, ApprovalStatus.REJECTED)
        self.assertEqual(self.store.get_task(self.task_id).status,
                         TaskStatus.BLOCKED)

    def test_expired_approval_cannot_be_approved(self):
        approval_id = self.store.request_approval(
            self.task_id, "execute", expires_in_minutes=60)
        with self.store.db:  # simulate the clock passing
            self.store.db.execute(
                "UPDATE approvals SET expires_at='2000-01-01T00:00:00+00:00' "
                "WHERE id=?", (approval_id,))
        with self.assertRaises(ValueError):
            self.store.decide_approval(approval_id, "approve",
                                       decided_by="Welington")
        self.assertEqual(self.store.get_approval(approval_id).status,
                         ApprovalStatus.EXPIRED)


class ExecutorContractTest(Base):
    def test_mock_success_evidence_zero_cost(self):
        mock = MockExecutor([MockOutcome(files_changed=("a.kt",))])
        result = mock.execute(self.request())
        self.assertTrue(result.ok)
        self.assertEqual(result.evidence.cost_usd, 0.0)
        self.assertEqual(result.evidence.cost_source, "zero")
        self.assertEqual(result.evidence.files_changed, ("a.kt",))
        self.assertFalse(result.evidence.timed_out)

    def test_gate_blocks_until_approved_then_runs_exactly_once(self):
        mock = MockExecutor()
        first = run_gated(self.store, mock, self.request())
        self.assertEqual(first.status, ExecutionStatus.WAITING_APPROVAL)
        self.assertEqual(mock.calls, [])  # nothing executed
        pending = self.store.list_approvals(ApprovalStatus.PENDING)
        self.assertEqual(len(pending), 1)
        self.store.decide_approval(pending[0].id, "approve",
                                   decided_by="Welington")
        second = run_gated(self.store, mock, self.request())
        self.assertTrue(second.ok)
        self.assertEqual(len(mock.calls), 1)
        # Approval was consumed: a second run needs a new human decision.
        third = run_gated(self.store, mock, self.request())
        self.assertEqual(third.status, ExecutionStatus.WAITING_APPROVAL)
        self.assertEqual(len(mock.calls), 1)

    def test_aider_blocked_by_zero_cost_before_spawning(self):
        runner = FakeRunner()
        aider = AiderExecutor(runner=runner, which=lambda _: "/fake/aider")
        result = aider.execute(self.request())  # max_cost_usd=0 default
        self.assertEqual(result.status, ExecutionStatus.BLOCKED_COST)
        self.assertEqual(runner.calls, [])
        self.assertIsNone(result.evidence.cost_usd)
        self.assertEqual(result.evidence.cost_source, "not_run")

    def test_aider_argv_no_shell_no_autocommit_and_cost_parsed(self):
        (self.root / "Main.kt").write_text("x")
        runner = FakeRunner(stdout="done. Cost: $0.00 token=" + "segredo123")
        aider = AiderExecutor(
            runner=runner, which=lambda _: "/fake/aider",
            isolation=IsolationProof(True, True, "sandbox-fake-teste"),
            isolated_root=self.root, changed_files=lambda _wd: ("Main.kt",))
        result = aider.execute(self.request(
            allow_unknown_cost=True, files=("Main.kt",),
            model="ollama_chat/modelo"))
        self.assertTrue(result.ok)
        argv, cwd, timeout, _env = runner.calls[0]
        self.assertEqual(argv, (
            "/fake/aider", "--no-auto-commits", "--no-dirty-commits",
            "--no-suggest-shell-commands", "--analytics-disable",
            "--no-check-update", "--model", "ollama_chat/modelo",
            "--message", "corrigir X", "Main.kt"))
        self.assertNotIn("--yes-always", argv)
        self.assertEqual(argv[-1], "Main.kt")
        self.assertEqual(result.evidence.cost_usd, 0.0)
        self.assertEqual(result.evidence.cost_source, "reported")
        self.assertNotIn("segredo123", result.evidence.stdout_tail)
        self.assertIn("[REDACTED]", result.evidence.stdout_tail)

    def gated_opencode(self, runner):
        (self.root / "Main.kt").write_text("x")
        return OpenCodeExecutor(
            runner=runner, which=lambda _: "/fake/opencode",
            isolation=IsolationProof(True, True, "sandbox-fake-teste"),
            isolated_root=self.root, pinned_version="1.0.0", changed_files=lambda _wd: ("Main.kt",))

    def test_reported_cost_above_limit_is_not_accepted(self):
        runner = FakeRunner(stdout="Total cost: $1.25")
        opencode = self.gated_opencode(runner)
        result = opencode.execute(self.request(
            allow_unknown_cost=True, max_cost_usd=0.0,
            files=("Main.kt",), model="ollama/modelo-local"))
        self.assertEqual(result.status, ExecutionStatus.BLOCKED_COST)
        self.assertEqual(result.evidence.cost_usd, 1.25)

    def test_opencode_unavailable_never_installs_or_spawns(self):
        runner = FakeRunner()
        opencode = OpenCodeExecutor(runner=runner, which=lambda _: None)
        result = opencode.execute(self.request(allow_unknown_cost=True))
        self.assertEqual(result.status, ExecutionStatus.UNAVAILABLE)
        self.assertEqual(runner.calls, [])

    def test_opencode_argv_and_timeout_evidence(self):
        runner = FakeRunner(timeout=True)
        opencode = self.gated_opencode(runner)
        result = opencode.execute(self.request(
            allow_unknown_cost=True, timeout_seconds=30,
            files=("Main.kt",), model="ollama/modelo-local"))
        self.assertEqual(result.status, ExecutionStatus.TIMEOUT)
        self.assertTrue(result.evidence.timed_out)
        self.assertIsNone(result.evidence.exit_code)
        self.assertEqual(result.evidence.stdout_tail, "parcial")
        argv, _, timeout, _env = runner.calls[0]
        self.assertEqual(argv, ("/fake/opencode", "run", "corrigir X",
                                "--standalone", "--format", "json",
                                "--model", "ollama/modelo-local",
                                "--file", "Main.kt"))
        self.assertNotIn("--auto", argv)
        self.assertEqual(timeout, 30)

    def test_request_validation(self):
        mock = MockExecutor()
        for bad in ({"timeout_seconds": 0}, {"timeout_seconds": 99999},
                    {"max_cost_usd": -1}, {"files": ("../fora.kt",)},
                    {"workdir": str(self.root / "inexistente")}):
            kwargs = {"task_id": self.task_id, "instruction": "x",
                      "workdir": str(self.root)}
            kwargs.update(bad)
            with self.assertRaises(ValueError, msg=str(bad)):
                mock.execute(ExecutionRequest(**kwargs))
        with self.assertRaises(ValueError):
            make_executor("desconhecido")


if __name__ == "__main__":
    unittest.main()
