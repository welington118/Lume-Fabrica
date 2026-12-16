# Worker dispatch planning — offline stage

## Purpose
Combine a validated task envelope with a supplied worker capability/trust snapshot and produce a deterministic placement recommendation. This is a planning boundary only; it is not a dispatcher or executor.

## Inputs
- A task envelope that passes TASK_ENVELOPE_V1 validation.
- Worker capability records with trust state, capabilities, runtime/build targets, bounded capacity and an attestation reference/expiry.

## Placement rules
- Only READY_FOR_TASK workers with an unexpired attestation claim and sufficient capacity can be ELIGIBLE.
- QUARANTINED, UNREGISTERED, expired, unverified or under-capacity workers are BLOCKED.
- Expired or not-yet-valid task envelopes are rejected before placement.
- Role-specific work (architecture, implementation, review and device testing) requires the matching worker role.
- Conditional build capabilities produce CONDITIONAL_REQUIRES_PREFLIGHT, never ELIGIBLE.
- DEVICE_TESTS require matching target runtime and device-tester role.
- PACKAGE tasks remain blocked until a separate release/package policy is reviewed.
- Deterministic ordering prefers eligible workers with more free slots, then worker ID.

## Important trust limitation
The input field attestation.verified is a claim supplied to this offline planner. The planner cannot verify cryptographic signatures, identity, revocation, challenge freshness or a registration service. A JSON file must never be treated as authenticated worker proof. A future coordinator must verify the signed attestation, nonce, expiry, worker registration and isolation evidence before generating this input.

## Safety
The planner validates the task envelope, reads JSON input and emits a placement report. It does not contact workers, send tasks, run commands, create credentials, reserve capacity, write queue state, execute code, sign artifacts, publish releases or merge pull requests. The result explicitly records dispatch_started=false and worker_contacted=false.
