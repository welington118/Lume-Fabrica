# Secure execution contracts — task envelope and artifact handoff

## Purpose
Define a strict, offline-validated boundary between a future coordinator, an isolated worker and an independent verifier. This change defines data contracts only. It does not create a daemon, network endpoint, worker registration service, executor, sandbox, queue service or credential issuer.

## Task envelope
Coordinator -> worker: immutable task envelope.

The envelope binds one task to a project, task type, full source commit, platform/version track, bounded lifetime, nonce, opaque authorization reference, resource limits and restrictive policy. It contains no shell command, script, environment values, token, secret, signing key or arbitrary execution payload. A future coordinator must authenticate the worker and validate the referenced authorization out of band; the offline validator does not authenticate identities or verify grants.

## Artifact handoff
Worker -> quarantine/object store: handoff manifest plus immutable artifacts.

Each artifact declares a safe relative logical path, SHA-256, byte size and media type. The handoff records the source commit, worker identifier, outcome and evidence references. SUCCEEDED is only the worker-reported task outcome; verification_status must remain PENDING_INDEPENDENT_REVIEW. The validator does not fetch artifacts, recompute hashes, verify signatures, prove provenance or accept a result.

## Required future control-plane checks
1. Authenticate worker identity and prove registration state.
2. Verify the task grant, audience, nonce uniqueness and expiry; reject replay.
3. Match task requirements to freshly attested capabilities and device/SDK evidence.
4. Allocate an ephemeral workspace with CPU, memory, time and output quotas.
5. Deny network by default; permit only task-scoped allowlists.
6. Never mount host home, Docker socket, SSH agent, production secrets or signing keys.
7. Store artifacts immutably and independently recompute every SHA-256.
8. Verify provenance and run independent tests/review before accepting any handoff.
9. Revoke task credentials and destroy the workspace after completion or timeout.

## Status semantics
- SUCCEEDED: worker says its assigned operation completed; not a quality approval.
- FAILED: worker reports operation failure.
- BLOCKED: required SDK, device, license, capacity or policy prerequisite is unavailable.
- PENDING_INDEPENDENT_REVIEW: mandatory state for every newly received handoff.
- Only a separate verifier may issue a future verified status under a separately versioned contract.

## Safety boundary
The validator is standard-library Python and performs local JSON validation only. It never executes a task, invokes a worker, contacts a network, reads credentials, accesses an artifact path or changes repository state. No automatic merge, signing, release, store upload, secret mutation or privileged execution is introduced.
