# Worker inventory and trust protocol

## Purpose
Discover what a host can actually contribute before scheduling work. The inventory is evidence input, not proof that a worker is trusted, online, isolated or ready to execute.

## Read-only preflight
Run `python3 -m factory.scripts.worker_preflight_inventory` from the repository root. The probe reports OS family/release, CPU architecture/count, optional Linux memory estimate, Python version, allowlisted tool presence and boolean SDK-environment presence. It never prints environment values, machine identifiers, usernames, hostnames, tokens or filesystem paths. It does not execute discovered tools, contact a network, inspect devices or register a worker.

## Trust states
- `UNREGISTERED`: local inventory only.
- `IDENTITY_VERIFIED`: authenticated identity and ownership confirmed by a future registration service.
- `PREFLIGHT_VERIFIED`: required tools/SDK versions and policy checks passed.
- `ISOLATION_VERIFIED`: executor sandbox and resource limits independently attested.
- `DEVICE_VERIFIED`: required target device/emulator and OS/API confirmed.
- `READY_FOR_TASK`: all task-specific checks and policy gates passed.
- `QUARANTINED`: integrity, policy, repeated-failure or security concern detected.

A worker cannot self-assert later trust states through this inventory document. Trust transitions require a separate control plane and independently verifiable evidence.

## Registration and task protocol (future implementation)
1. Worker initiates registration to an authenticated coordinator using short-lived credentials.
2. Coordinator issues a unique worker ID and challenge; credentials are scoped, revocable and never placed in source control.
3. Worker submits signed inventory with expiry, tool versions, SDK versions, architecture, capacity and optional attached-device metadata.
4. Coordinator verifies signature, freshness, allowlisted capabilities and policy before making the worker schedulable.
5. Each task receives a short-lived capability token scoped to one task, repository branch and artifact namespace.
6. Executor creates an ephemeral isolated workspace; no host home directory, Docker socket, SSH agent, production secrets or signing keys are mounted.
7. Worker returns patch/artifact references, hashes, logs, toolchain metadata and exit status.
8. Independent verifier checks provenance, hashes, test evidence and policy before results enter shared memory.
9. Credentials are revoked at task end; workspace and temporary data are destroyed under retention policy.

## Scheduling and cooperation
- Use actual observed capabilities, not a static OS label.
- Prefer compatible workers with capacity and reliable history; enforce quotas and fairness.
- Parallelize independent DAG nodes; serialize shared mutable resources.
- Use content-addressed artifacts and immutable handoff manifests.
- Shared modules fan out to dependent platform/version test matrices.
- A platform/version without an available SDK, runner or device remains BLOCKED; never infer success from another platform.

## Safety boundaries
No inbound unauthenticated worker commands, arbitrary shell endpoint, long-lived shared token, host filesystem mount, privileged container, Docker socket, automatic production signing, store upload, secret mutation or automatic merge. Network egress should be denied by default and allowlisted per task. Human approval remains required for irreversible/high-impact actions and new paid services.

## Current implementation boundary
The local probe is read-only and emits an inventory snapshot. It is not a daemon, agent, registration client, scheduler, executor, network service or worker. No real worker was contacted or provisioned by adding this protocol.
