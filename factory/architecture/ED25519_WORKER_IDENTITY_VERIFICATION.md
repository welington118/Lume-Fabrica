# Ed25519 worker identity challenge verification — offline stage

## What is implemented
- Versioned challenge document bound to worker ID, challenge ID, nonce, audience, issue/expiry timestamps and SHA-256 fingerprint of the DER SubjectPublicKeyInfo.
- Ed25519 public-key parsing and signature verification using the pinned Python cryptography dependency.
- Canonical JSON payload (UTF-8, sorted keys, compact separators) to avoid ambiguous serialization.
- Strict expected-nonce and expected-audience comparison, expiry/future checks and a maximum five-minute challenge lifetime.
- Tests for valid proof, payload tampering, wrong nonce/audience, expiry, future issue time, fingerprint mismatch, unsupported key type, excessive lifetime and bad signature.

## Protocol boundary
The worker signs the canonical challenge payload with its private Ed25519 key. Only the public key is included in the challenge. Private keys must remain in a protected keystore and must never be committed, uploaded as artifacts or sent to the coordinator.

The verifier is offline. The caller must obtain the expected nonce from a trusted coordinator over an authenticated channel. A nonce is not one-time merely because it is random: the future coordinator must persist issued/consumed challenge IDs and reject replay atomically. This tool does not issue challenges, maintain a replay database, authenticate the coordinator, consult key revocation, validate registry enrollment, or bind authorization to a task envelope.

## Security limitations
A valid signature proves possession of the private key corresponding to the supplied public key for this payload. It does not prove the key belongs to a previously registered worker unless the fingerprint is compared with a trusted registration record. It does not prove sandbox isolation, device ownership, worker health or capability claims. It never authorizes dispatch.

Production integration requires a separate trusted control plane with pinned registration roots, signed registry events/checkpoints, atomic nonce consumption, key rotation/revocation, authenticated coordinator channels, short-lived task-scoped authorization and independent review.

## Safety
No worker is contacted. No network access, daemon, shell, task execution, secret storage, runner change, release or merge is introduced. The CLI reads one JSON file and emits a verification report.
