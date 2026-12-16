# Worker identity and registration — offline ledger stage

## Purpose
Define a deterministic, append-only registration event ledger and enforce trust-state transitions before a worker can be considered READY_FOR_TASK by local planning tools.

## Lifecycle
- UNREGISTERED: no accepted enrollment.
- IDENTITY_VERIFIED: independent verifier recorded identity evidence for a stable public-key fingerprint.
- PREFLIGHT_VERIFIED: independent preflight evidence was recorded.
- ISOLATION_VERIFIED: independent sandbox/isolation evidence was recorded.
- DEVICE_VERIFIED: optional target-device evidence was recorded after isolation.
- READY_FOR_TASK: trust coordinator recorded readiness after isolation (device-specific tasks still require target runtime evidence).
- QUARANTINED: worker is suspended and cannot be selected.
- REVOKED: terminal state; worker cannot return to service through this ledger.

Every event includes a sequence, actor, timestamp, subject-key SHA-256 fingerprint, evidence reference and evidence SHA-256. A per-worker SHA-256 chain detects accidental or unsophisticated tampering and enforces ordering.

## Critical cryptographic limitation
This implementation verifies JSON structure, state transitions, timestamps, stable key fingerprints and the event hash chain. It does NOT authenticate the actor, prove public-key possession, verify a digital signature, validate evidence contents, check revocation against a trusted authority, or protect the chain against an attacker who can rewrite the full ledger and recompute every hash. The actor_id is a claim, not an authenticated identity. Do not use this offline report as a security credential or dispatch authorization.

Before production use, a trusted control plane must:
1. Issue a fresh single-use challenge bound to worker ID, public-key fingerprint, audience and expiry.
2. Verify a signature over the challenge using an audited cryptographic library and pinned trust roots.
3. Independently attest preflight, sandbox policy and device/SDK capabilities.
4. Sign each ledger event or checkpoint and store checkpoints in append-only/WORM storage.
5. Enforce nonce replay protection, key rotation, revocation and short-lived task-scoped credentials.
6. Authenticate coordinators and verifiers separately; workers cannot verify themselves.
7. Keep signing keys and production secrets outside worker workspaces.

## Safety
The validator is offline, read-only with respect to worker machines, and uses only Python's standard library. It reads a supplied JSON ledger and reports derived trust states. It does not contact workers, issue challenges, store credentials, invoke commands, create a daemon, or authorize a real dispatch.
