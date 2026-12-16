# GitHub Actions block: root cause and local audit — 2026-12-16

## Root cause (infrastructure/billing, not code)

Jobs end before any step because the account's included GitHub Actions usage
for the Dec 1–31, 2026 cycle is exhausted and the spending budget is $0:

- Actions Compute: $12.00 used / $12.00 included (100%); 1,935.96 Linux minutes.
- Actions Storage: 0.5 GB used / 0.5 GB included (100%).
- Budget "Actions": $0.00 / $0.00, "100% of budget limit used", "Usage blocked".
- Plan: GitHub Free; no payment method on file; no failed-payment banner.
- Included usage resets in 16 days from 2026-12-16 (next cycle).

Repository Actions settings are correct: Actions enabled, all actions allowed,
default token permission read-only, Actions cannot create/approve PRs, and no
self-hosted runners are configured.

## Run evidence (branch dev/fabrica-core, commit bf25c3e, push)

| Run | Workflow | Job | Steps executed |
|---|---|---|---:|
| 49719118942 | Lume Factory Controller Tests | controller-tests | 0 |
| 49719118879 | Lume Fabrica Core CI | tests | 0 |
| 49719118827 | Lume Factory Autonomous Quality Cycle | Bounded factory quality cycle | 0 |

Annotation on all three: "The job was not started because recent account
payments have failed or your spending limit needs to be increased."

## Owner actions that unblock CI (choose one)

1. Wait for the included-usage reset at the next billing cycle.
2. Add a payment method and raise the Actions budget above $0 in
   Settings > Billing & plans > Budgets and alerts.
3. Configure a self-hosted runner (does not consume included minutes).
4. Make the repository public (standard runners are free for public repos) —
   only if the owner explicitly wants the code public.

Reducing workflow count/concurrency also preserves minutes: every push to
dev/** currently triggers several workflows at once.

## Local audit executed instead of CI (2026-12-16)

Environment: Python 3.12.3, branch snapshot of dev/fabrica-core.

- Workflow YAML files: all 4 parse as valid YAML; permissions contents: read.
- Secret scan (token/private-key patterns): no findings.
- `python3 -m unittest discover -s factory/tests`: initially 301 tests,
  6 failures, 3 import errors. After the fixes below: 0 failures, 3 import
  errors (`cryptography` not installed locally; the workflow installs
  factory/requirements-crypto.txt, so those 3 modules are locally unverified).
- Core `tests/` are pytest-style (11 tests); pytest is not installed locally,
  so they were not executed in this audit. CI remains unverified remotely.

## Fixes applied on dev/fabrica-core

1. `factory/scripts/agent_runtime_contract.py` — a patch escaping the allowed
   paths (e.g. `.github/workflows/release.yml`) now reports
   `PATCH_OUT_OF_SCOPE` instead of only `UNSAFE_PATCH_PATH`.
2. `factory/scripts/plan_worker_dispatch.py` — a worker attestation must stay
   valid until the end of the task window, otherwise `attestation_expired`.
3. `factory/scripts/plan_cross_platform_work.py` — a conditional build target
   only counts when the task explicitly declares the conditional capability;
   otherwise the placement is `BLOCKED`.
4. `factory/orchestration/worker-capability-matrix.json` — Termux capabilities
   are conditional (require preflight), matching the documented profile.
5. `factory/scripts/plan_parallel_batches.py` — unknown task fields now raise
   "unsupported task fields: ..." with the field names.
6. `factory/templates/wear-os/README.md` and
   `factory/templates/android-tv/README.md` — explicit not-build-certified /
   not-included disclaimers.

## Autonomy status (not overstated)

Registered agents, manifests and workflows exist and their contracts are
tested locally. Not yet proven: a connected execution environment running
agents end to end, Android compilation/artifacts, or PR creation by the
factory. Those require working CI (above) and remain gated by human approval
for writes, destructive operations and publication. `main` was not modified
and PR #1 was not merged.
