# Bounded repair planning

## Scope

This component turns a verified structured diagnosis into a repair plan. It is deliberately not an executor: it never invokes a shell, applies a patch, runs tests, contacts workers, creates branches, or merges/releases.

## Preconditions

- Diagnosis must be exactly `SOURCE_OR_TEST_FAILURE` with status `DIAGNOSIS_ONLY` and `repair_plan_allowed=true`.
- The request pins a full baseline commit SHA and SHA-256 digest of the evidence.
- Only paths under `factory/` or `isolated-workspaces/` may be proposed. Absolute paths, traversal and workflow paths are rejected.
- Targeted tests and a full regression suite are both mandatory.
- An independent reviewer identity and role must be supplied.

## Two-attempt ceiling

The planner accepts attempt numbers 1 or 2 only. This local check is not a durable global counter and does not prevent replay or concurrent duplicate requests. Before any future executor acts, it MUST atomically reserve the attempt in a trusted durable ledger keyed by failure_id, enforce a maximum of two, bind the reservation to the baseline SHA and evidence digest, and reject replay/rollback. Until that ledger and an isolated executor exist, plans remain informational and cannot trigger execution.

## Future execution contract

A future isolated executor must re-check the durable attempt ledger, baseline, approved path set, toolchain capability and sandbox profile. It must preserve a pre-change snapshot, apply the smallest patch, run targeted tests and full regression, preserve all reports, and obtain independent review. Stop after two attempts, on new failures, on scope expansion, or when required evidence/capabilities are missing.

## Hard prohibitions

No arbitrary shell strings or task-supplied commands; no secrets; no production credentials; no remote shell; no writes to `main`, PLAY, release branches, workflows, permissions, signing or publication configuration. No merge or release. Missing evidence is BLOCKED, never PASSED.
