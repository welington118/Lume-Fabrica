# Factory role-based authorization policy

## Scope

This change adds an offline, fail-closed RBAC decision function. It is a policy evaluator, not an identity provider, network service, credential issuer or execution engine.

## Roles

- observer: read-only inspection (no write permission is implied).
- worker: receives only explicitly scoped task permissions in a future integration.
- builder: may prepare narrowly scoped draft patches when explicitly allowed.
- test-operator: may request approved test operations in a future isolated runner.
- security-reviewer: independent review actions, never self-review.
- release-manager: role name reserved for governance; release and publication remain hard-denied by this implementation.
- policy-admin: reserved for future separately governed policy maintenance; not granted implicit permissions.

No role grants capabilities by name alone. Each allowed action must be an explicit role/action/resource-prefix tuple. Default is DENY.

## Mandatory denials

MERGE, RELEASE, PUBLISH, SIGN_PRODUCTION, MANAGE_SECRETS, CHANGE_RUNNER_PERMISSIONS, DELETE_PROTECTED_BRANCH and DISABLE_AUDIT are hard-denied regardless of role. Policy-level explicit denials take precedence over permissions.

Principal must be ACTIVE, within a timezone-aware validity window, and scoped to the requested resource. Self-approval and self-review are denied for designated review actions.

## Trust limitations

The evaluator does not authenticate the caller or prove possession of a key. It does not verify policy signatures, trusted policy pins, revocation freshness or identity-provider status. The policy digest is an identifier for audit correlation, not a signature. A caller must obtain policy bytes and principal identity from an independent authenticated control plane before relying on a decision.

## Future production integration

A production service requires authenticated workload identities (for example mutually authenticated service identities), short-lived credentials, signed/versioned policies, independent key management, revocation propagation, durable audit checkpoints, per-project resource scoping, rate limiting, separation of duties, policy review and incident response. The authorization decision must be bound to the exact task envelope, commit, evidence digest and expiry, and independently rechecked by the sandbox before execution.

## Safety boundary

No arbitrary command execution, shell, worker contact, dispatch, patch application, secrets access, runner permission changes, protected branch changes, merge, release or publication is introduced. The result is a decision record only; execution flags remain false.
