# Transactional task leases and local dispatch control

## Scope

This module is a local SQLite lease ledger and state-transition prototype. It does not run a network listener, broker, dispatcher, worker process, build, test or arbitrary command. A successful lease record means only that the local ledger reserved a task and its exclusive resource keys.

## Acceptance gates

Lease acquisition requires all of the following inputs:
- A result from the authenticated-message verifier with signature verification and nonce consumption recorded, for the same worker, with message type `LEASE_ACCEPT`.
- An explicit RBAC `ALLOW` for action `ACCEPT_LEASE`, resource `tasks/<task_id>`, and the same pinned authorization-policy digest.
- A trusted worker record in `READY_FOR_TASK` with a matching public-key fingerprint and all requested capabilities.
- A bounded capacity report, task-envelope digest, source commit, target, idempotency key and unique resource keys.

These are local data contracts. Passing dictionaries to a library function does not independently authenticate their origin. A production coordinator must obtain and pin the verifier result, RBAC decision and worker record from authenticated services; callers must not be allowed to fabricate these inputs.

## State and concurrency

The ledger uses SQLite transactions with `BEGIN IMMEDIATE`, foreign keys, WAL and synchronous FULL. It enforces one live lease per task, unique idempotency keys, exclusive resource locks, worker concurrency limits and a monotonically increasing fencing token. Repeated identical requests return the same active lease; reuse of an idempotency key for different content is rejected.

States are `OFFERED`, `ACCEPTED`, `ACTIVE`, `COMPLETED`, `EXPIRED`, `REVOKED` and `FAILED`. The current prototype creates accepted leases directly in `ACTIVE`; the other states are represented for future coordinator integration. Expiry is evaluated transactionally when a lease operation occurs. Renewal and completion require the current worker and fencing token; revocation is a local administrative transition.

## Security boundaries

- Fencing tokens are monotonic within this database. A real worker-side resource service must enforce them; this ledger cannot stop a stale external process on its own.
- SQLite is single-host coordination, not distributed consensus. It does not protect against privileged database rollback, replacement or filesystem compromise.
- Capacity and capability data are snapshots/reports, not live proof that a worker remains available.
- Lease acquisition is not task authorization beyond the explicit local RBAC gate, and is not dispatch.
- The code does not contact workers, reserve physical devices outside its local lock table, execute source, change protected branches, merge, sign, release or publish.

## Production prerequisites

Before network-facing deployment, use authenticated coordinator and worker identities, signed policy/registry snapshots, shared transactional storage with rollback protection, durable audit anchoring, lease expiry/revocation propagation, worker-side fencing enforcement, quotas/rate limits, sandboxed execution, independent security review and operational monitoring.
