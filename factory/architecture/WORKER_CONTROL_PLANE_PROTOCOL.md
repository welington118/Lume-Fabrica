# Worker control-plane protocol — phase 1

## What this phase delivers

A versioned, bounded message contract for future coordinator/worker communication, plus an offline structural validator. Message types cover registration request, heartbeat, capability report, lease request/offer/accept, task result, quarantine notice and revocation notice.

Messages carry:
- UUID message and correlation identifiers;
- principal and worker identifiers;
- short issue/expiry window (maximum 120 seconds);
- one-time nonce;
- bounded structured payload;
- Ed25519 algorithm marker, public-key fingerprint and signature field.

The validator rejects unknown fields and message types, expired/future messages, excessive lifetimes, malformed identifiers, prohibited command/secret payload fields and malformed signature encoding. It emits a canonical message digest for audit correlation.

## Explicitly not implemented

This is not a network service, message broker, identity provider or live worker fleet. The validator checks structure only. It does **not** verify the Ed25519 signature, authenticate the principal, bind the fingerprint to a trusted non-revoked registry record, consume nonces, evaluate RBAC, persist leases, contact workers, dispatch tasks or execute code. A syntactically valid signature field is not proof of identity.

No agent is registered or made eligible by this module. No capability report is trusted merely because it appears in a message.

## Required gateway before deployment

A separately administered gateway must:
1. Authenticate the transport and principal using mutually authenticated identities.
2. Verify Ed25519 over an explicitly specified canonical signed representation and compare the key fingerprint to an independently pinned registry/policy snapshot.
3. Enforce key rotation, expiry, revocation and audience.
4. Consume nonce and message ID atomically in durable anti-replay storage.
5. Evaluate task-bound RBAC, scopes, commit SHA, evidence digest, worker capability and lease limits.
6. Append the authorization/lease decision to the independently anchored audit ledger.
7. Apply rate limits, quotas, bounded message sizes, timeout and circuit-breaker controls.
8. Keep workers in isolated sandboxes with no host mounts, production secrets, privileged execution or unrestricted network.
9. Require independent review for artifacts and never auto-merge or auto-release.

## Protocol lifecycle (target design)

`REGISTER_REQUEST → identity verification → CAPABILITY_REPORT → policy approval → HEARTBEAT → LEASE_REQUEST → LEASE_OFFER → LEASE_ACCEPT → isolated execution → TASK_RESULT → independent artifact review`.

Every transition is a future gateway responsibility. This repository change defines message shapes and validation only; it does not perform the transitions.

## Operational controls

- Use monotonic server time for lease deadlines and synchronized UTC for audit timestamps.
- Enforce one-time nonce consumption and idempotency by message_id in a transactional store.
- Revoke by principal/key fingerprint, invalidate active leases and quarantine affected workers.
- Bound heartbeat frequency, task lease duration, payload bytes and result artifact size.
- Persist all denials and security events without recording secrets or environment values.
- Separate control-plane and worker credentials; never store private keys in the repository or worker artifacts.

## Safety boundary

No network listener, shell, arbitrary command payload, remote execution, worker dispatch, secret access, runner permission change, protected branch modification, merge, release or publication is introduced.
