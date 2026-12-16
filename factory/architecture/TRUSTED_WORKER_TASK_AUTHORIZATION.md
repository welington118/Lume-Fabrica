# Trusted worker authorization — offline integration boundary

## Decision flow

1. Pin the exact registry snapshot and key-policy bytes using SHA-256 values obtained through an independent trusted channel.
2. Validate the worker event ledger and require its terminal state to be READY_FOR_TASK.
3. Require the challenge public-key fingerprint to equal the registered worker fingerprint.
4. Require exactly one ACTIVE key-policy entry for that worker/fingerprint and enforce its validity window. Rotation is represented by adding a new ACTIVE fingerprint and marking the previous key RETIRED or REVOKED in a newly pinned policy snapshot.
5. Bind the Ed25519 challenge audience to the exact task ID and source commit.
6. Look up a coordinator-issued nonce in SQLite, bound to worker and audience. Hold BEGIN IMMEDIATE across lookup, signature verification and conditional consumption so concurrent consumers cannot both succeed.
7. Return an authorization record only. Dispatch remains false; no worker is contacted and no code is executed.

## Trust and replay requirements

The hash-chain registry is not self-authenticating. A caller must obtain both expected SHA-256 pins from a separate trusted channel. The event ledger's actor IDs and evidence references remain claims unless independently authenticated. A locally editable policy file is not a root of trust without its out-of-band digest.

The SQLite helper is a local single-database replay guard, not a distributed coordinator. Production use requires durable access-controlled storage, atomic transactions across replicas, backup/restore rollback protection, authenticated nonce issuance, audit logging, key-policy signing or pinned distribution, and independent revocation governance. A nonce must be issued by an authenticated coordinator; the library's issue_nonce helper does not authenticate its caller.

## Key lifecycle

- ACTIVE: eligible only within not_before/not_after.
- RETIRED: no new authorizations; retained for audit.
- REVOKED: immediately denied.
- Rotation requires a new independently reviewed policy snapshot and a new trusted digest pin. Never reuse a fingerprint entry to silently replace key material.

## Scope and safety

This stage is an offline authorization gate, not a production control plane. It does not dispatch, reserve workers, execute commands, create credentials, contact networks, alter runners, touch secrets, sign APKs, publish releases or merge pull requests. The result explicitly sets dispatch_started=false, worker_contacted=false and code_executed=false.

The gate does not prove isolation, device ownership, worker health, capability claims or the authenticity of registry evidence. A successful result must not be interpreted as permission for automatic execution. Independent policy review and a separately designed sandboxed executor remain mandatory.
