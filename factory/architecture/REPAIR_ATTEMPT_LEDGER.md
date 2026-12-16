# Repair attempt ledger

## Purpose

Reserve repair-plan attempts atomically per `failure_id`, with a hard maximum of two. Each failure is pinned to one baseline commit and one evidence SHA-256 digest. SQLite uses transactions with `BEGIN IMMEDIATE`, foreign keys, a busy timeout, WAL journaling and FULL synchronous durability.

## Guarantees within one trusted local host

- Concurrent reservations serialize through SQLite's write lock.
- Attempt numbers must be sequential: 1, then 2.
- Duplicate/replayed requests are rejected by the primary/unique keys and sequence check.
- A failure_id cannot be rebound to another baseline or evidence digest.
- Third and skipped attempts are rejected.
- Reservation is committed before the informational plan is returned.

## Important limits

This is a local single-host ledger, not a distributed trusted control plane. A privileged actor can replace, delete, restore or roll back the database and its WAL files. Filesystem snapshots/backups can also roll back state. It does not authenticate callers, provide multi-host consensus, or make the ledger tamper-proof. Do not use it as the sole authorization for a production executor.

Before any execution, deploy a separately administered durable service with authenticated identities, append-only or WORM audit storage, monotonic sequence/anti-rollback controls, atomic reservation, backup/restore controls, and independent monitoring. Until then this component only reserves local plan attempts; it never executes source changes or tests.

## Operations and privacy

Protect the database file and parent directory with restrictive OS permissions and encrypted storage where appropriate. Do not put secrets or personal data in failure IDs or evidence. Back up the database and WAL consistently; test restoration and ensure rollback cannot silently reset the attempt counter in any future trusted service.

## Non-goals

No shell execution, patch application, worker dispatch, network service, secrets access, merge, release or publication.
