# Authenticated control-plane messages and replay protection

## Scope

This module verifies worker-originated Ed25519 messages and atomically consumes a coordinator-issued one-time nonce. It is an offline library/CLI gate; it is not a network listener, message broker, worker dispatcher or execution service.

## Signed bytes

The signature covers canonical UTF-8 JSON using sorted keys and compact separators, with only `auth.signature` omitted. The algorithm and public-key fingerprint remain inside the signed `auth` object. This avoids circular signing while binding the key identifier and every message field, including message ID, message type, principal, worker, timestamps, correlation ID, nonce and payload.

## Trust inputs

The verifier requires:
- A worker registration ledger that validates to `READY_FOR_TASK`.
- A versioned key policy with the worker key in `ACTIVE` state and within its validity window.
- A separately supplied trusted public-key bundle whose PEM key hashes to the fingerprint pinned by both the registry and policy.
- A coordinator-issued nonce record bound to worker ID, principal ID, message audience and expiry.

All snapshots and key material must be delivered and pinned through an independently authenticated channel. The local verifier does not establish that channel.

## Replay protection

SQLite uses `BEGIN IMMEDIATE` to serialize competing consumers. The nonce table has a primary key and a single-use consumed state; the message table has unique message ID and nonce constraints. Signature verification and consumption occur within the same transaction. A duplicate message ID, duplicate nonce, expired nonce, wrong audience or competing replay fails closed.

The local database is not a distributed consensus system. Production requires durable access-controlled storage, backup/rollback protection, authenticated coordinator nonce issuance and atomicity across all verifier instances.

## Message scope

Only worker-originated message types are accepted. `principal_id` must equal `worker_id`. Coordinator-originated messages such as `LEASE_OFFER` and enrollment messages require a separate coordinator identity and authorization path; this verifier deliberately rejects them.

Nested payload keys that could represent commands, shells, scripts, executable paths, environment, secrets, tokens, credentials or passwords are rejected. No arbitrary command or executable field is supported.

## Explicit non-capabilities

The verifier does not contact workers, listen on a port, dispatch tasks, create leases, reserve devices, run builds/tests, execute code, alter repository source, merge PRs, sign production packages or publish releases. An authenticated message is only accepted for later policy processing; it is not task authorization.

## Future production prerequisites

A trusted service must implement coordinator identity, nonce issuance, key rotation/revocation distribution, authenticated snapshot delivery, durable shared storage, audit anchoring, RBAC action/resource checks, lease state transitions, rate limits, quotas and sandboxed execution. Independent security review is required before enabling network-facing use.
