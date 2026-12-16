# Lume Factory — shared skill knowledge

This directory is the versioned knowledge base shared by Lume Factory agents.
A skill is not considered operational merely because it is documented or listed.

## Lifecycle

1. `discovered`: a candidate was found in official documentation, a maintained
   repository, F-Droid, or a relevant engineering community.
2. `evaluated`: source, maintainer activity, immutable version, license,
   dependencies, platform compatibility, network needs, and cost were checked.
3. `validated`: a reproducible test or benchmark passed in an isolated
   environment and its evidence was recorded.
4. `available`: the capability is actually callable in the current runtime,
   its safety boundaries are enforced, and a smoke test passed.
5. `blocked` / `retired`: the reason and a safe alternative must be recorded.

## Shared agent profiles

`agent-profiles.json` defines reusable role playbooks for the researcher,
architect, Android developer, CI engineer, QA engineer, independent security
reviewer, and GitHub integrator. These are role definitions, not live agents.
Every profile lists required skills, inputs, outputs, allowed/forbidden actions,
and evidence requirements. Runtime status stays `not_connected` until a real
agent runtime is integrated and independently attested.

Validate the profiles with `python3 factory/scripts/validate_agent_profiles.py`.
The validator checks that every referenced skill exists in
`skill-catalog.json`, and rejects unsafe role claims and permission overlaps.

## CI runner diagnostics

`python3 factory/scripts/classify_actions_job.py` reads one GitHub Actions job
JSON object from standard input and classifies it without network access.
It distinguishes a job completed without runner allocation, a job waiting for
a runner, missing execution evidence, actual step failures, and fully successful
jobs. Empty steps or missing logs are never treated as a pass.

Example:
`python3 factory/scripts/classify_actions_job.py < job.json`

The classifier is an evidence helper, not a runner manager. It cannot allocate
runners, change repository settings, or retrieve logs itself.

## Rules for every agent

- Read the skill catalog and the agent profile before selecting a tool or
  claiming a capability.
- Prefer free, open-source, locally executable tools; verify the exact license
  and version before adoption. "Open source" does not automatically mean
  cost-free to operate or safe to run.
- Pin tools to immutable releases or commit SHAs. Never install an unpinned
  `latest` build in a reproducible worker.
- Do not upload private repository source, logs, artifacts, or user data to an
  external model or service without explicit authorization.
- Do not access secrets, production credentials, billing, protected settings,
  or production signing material.
- Execute untrusted code only in a disposable sandbox with no network, no
  secrets, no host mounts, resource limits, and a timeout. Until that sandbox
  is implemented and tested, code execution remains blocked.
- A CI run with missing jobs, steps, or logs is **unverified**, not passed.
- Record source URL, exact version/SHA, license, test command, result, and
  limitations for every newly validated skill.
- Share knowledge by committing reviewed documentation and tests to an
  isolated `dev/**` branch. Never modify `main`, `master`, `PLAY`, release,
  or production branches.
- Open Draft PRs only. No automatic merge, release, APK publication, or
  signing.

## Current limitation

The GitHub connector can inspect repository metadata, files, branches, commits,
and PRs, and can create changes on authorized DEV branches. It does not expose
a verified local Android build environment or runner administration. A GitHub
Actions job without retrievable steps/logs cannot be diagnosed as a source
failure or declared successful. See the catalog and profile files for the
precise status of each capability and agent role.

## Declarative task dispatcher

`python3 factory/scripts/dispatch_task.py` accepts one JSON task from standard
input and maps its `task_type` to one of the seven documented role profiles:
research, architecture, android_change, ci_diagnosis, qa_validation,
security_review, or github_delivery.

The dispatcher checks the repository scope, exact task fields, profile
uniqueness, and required skill references. It returns the profile's allowed
and forbidden actions and required evidence. Because all current profiles are
`not_connected`, valid tasks return `plan_only_not_executable`. The dispatcher
never invokes a model, starts execution, calls tools, accesses GitHub, or applies
a patch. A profile file cannot grant runtime permissions or attest an agent.


## Zero-cost and licensing gate (mandatory)

The factory must not require paid services, paid APIs, usage-based billing,
mandatory subscriptions, or recurring renewals. Approved technology models are:

- Free/open-source software that can also be operated without a required paid service.
- Self-hosted free software, with infrastructure and resource costs explicitly
  accounted for; it is not considered zero-cost if it requires paid hosting.
- Proprietary software only when a legitimate perpetual license has no
  mandatory subscription or renewal. Verify the vendor terms before adoption.

For every tool or dependency, record the exact SPDX/vendor license, immutable
version or commit, commercial-use rights where applicable, redistribution and
notice obligations, and any operational cost. "Free download", "open source",
"free tier", or "lifetime" marketing alone is not proof of zero lifetime cost.
If free operation cannot be demonstrated, mark the capability `blocked` or
`evaluated`, never `available`. Do not add billing, paid API keys, trial plans,
or paid SaaS fallbacks.


## Multi-task controller (planning only)

`python3 factory/scripts/task_controller.py` accepts a JSON document with
`schema_version: 1`, the authorized repository, and a non-empty `tasks` array.
Each task has an ID, supported task type, goal, repository, priority (1 highest
through 5 lowest), and dependency IDs.

The controller rejects duplicate IDs, missing dependencies, self-dependencies,
cycles, unknown task types, out-of-scope repositories, invalid priorities, and
unexpected fields. It uses deterministic topological ordering; among currently
ready tasks, priority then task ID breaks ties. Each task is routed through
`dispatch_task.py`. The result is always planning-only while profiles are
`not_connected`; execution is explicitly disabled. No model, API, network,
sandbox, process, or GitHub write is invoked.


## Read-only worker (restricted local diagnostics)

`python3 factory/scripts/read_only_worker.py` accepts one JSON request on
standard input. Its only allowlisted operations are:

- `{"operation":"catalog_audit"}`: read the fixed skill catalog and run its
  existing validator.
- `{"operation":"profile_audit"}`: read the fixed catalog and profile files
  and run the existing profile validator.
- `{"operation":"job_classify","payload":{...}}`: classify a supplied Actions
  job metadata object using the existing evidence classifier.

The worker rejects unknown fields and operations. File-audit operations do
not accept caller-supplied paths. It has no shell, subprocess, network, model,
GitHub-write, secret, patch, or arbitrary-code interface. Every response
explicitly reports execution disabled and no writes/network/subprocess use.

This is a deterministic read-only diagnostic adapter, **not** an isolated
sandbox, agent runtime, patch executor, or proof of autonomy. Its tests must
run in a verified Python environment before the capability can be marked
validated or available. The existing agent profiles remain `not_connected`.


### Input hardening

The worker parser rejects duplicate JSON object keys at any nesting level and
limits the raw request to 1 MiB. This reduces ambiguity and unbounded input
size; it does not provide process isolation or a security sandbox.

### CI evidence status (2026-12-12)

The PR #94 and PR #95 push-triggered skill-catalog workflow runs both ended in
failure with empty step summaries. Their job-log downloads returned
`BlobNotFound`. The cause is undetermined. The worker and its tests therefore
remain `evaluated`, not `validated` or `available`, until a run exposes actual
steps, logs, and a successful exit code.


## Declarative sandbox contract (execution blocked)

`sandbox-contract.json` defines minimum isolation and evidence requirements
for a future disposable worker: network and credentials denied, no host mounts
or Docker socket, no privileged/root execution, read-only root filesystem,
ephemeral workspace, bounded CPU/memory/PIDs/time, filesystem escape defenses,
and auditable output hashes.

`python3 factory/scripts/sandbox_contract.py` exposes static validation through
`validate_contract`; `python3 -m unittest factory.tests.test_sandbox_contract`
covers policy regressions and negative cases. The GitHub workflow includes the
new test file when the relevant paths change.

**Important:** this is a declarative contract only. It does not start Docker,
Podman, namespaces, cgroups, seccomp, AppArmor, or any other isolation layer.
`execution_enabled` remains false and runtime status remains blocked until
each promotion gate has reproducible evidence from a real isolated runtime
and an independent security review. Passing the static validator alone cannot
promote the sandbox to available.
