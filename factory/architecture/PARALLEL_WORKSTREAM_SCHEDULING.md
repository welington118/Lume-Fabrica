# Parallel workstream scheduling — planning phase

## Purpose
Convert a dependency graph into deterministic batches that can be worked on concurrently. Unlike grouping tasks by a shared label, every task in a batch must be dependency-ready and configured capacity and exclusive-resource limits are enforced.

## Inputs
- A non-empty set of uniquely identified tasks.
- Explicit dependency IDs and target platform.
- Optional priority from 0 to 100 (default 50).
- Optional exclusive resource key for workspaces, device pools or other non-shareable resources.
- Global parallel limit (1–64) and optional per-platform limits.

## Scheduling rules
1. Reject unknown dependencies, duplicate IDs, self-dependencies and cycles.
2. Only tasks whose dependencies were completed in earlier batches are eligible.
3. Select eligible tasks in deterministic priority-descending, task-ID order.
4. Respect global and per-platform concurrency limits.
5. Never place two tasks with the same non-null exclusive key in one batch.
6. Treat each batch as a barrier: the next batch is planned after all tasks in the current batch are assumed complete.

The barrier model is intentionally conservative and easy to audit. It may leave capacity idle when one task in a batch runs longer than another; a future event-driven scheduler could improve utilization after real worker execution and durable leases exist.

## Output and safety boundary
The planner emits ordered batches and explicit safety flags. It does not contact workers, reserve resources, dispatch tasks, execute code, modify source files, create leases, merge pull requests or publish artifacts.

A plan is not proof that a worker, SDK, license, device or runner is available. The dispatch planner and preflight/attestation gates remain separate prerequisites. A missing or stale capability must remain blocked, not be treated as available.

## Example
An input with shared-core, Android tests and Windows tests produces a first batch containing shared-core, followed by a batch where Android and Windows can proceed together. If two tasks require the same exclusive device pool, they must be placed in different batches.

## Future work
A production scheduler requires authenticated worker identities, cryptographic message verification, one-time nonce consumption, task-bound RBAC, durable lease state, revocation, resource reservations, quotas, timeout handling, independent audit anchoring and sandboxed execution. This module intentionally provides none of those operational capabilities.
