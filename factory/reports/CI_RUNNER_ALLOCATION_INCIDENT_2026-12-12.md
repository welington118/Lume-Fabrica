# GitHub Actions runner allocation incident — 2026-12-12

## Summary

The inspected Lume Factory and Android build jobs were marked failed by GitHub, but no runner was allocated and no step executed. This is an infrastructure/allocation failure state, not evidence of a failing test or Android source compilation error.

## Directly observed job evidence

| Workflow run | Job ID | Job name | Conclusion | Runner ID | Runner name | Steps |
|---|---:|---|---|---:|---|---:|
| 48998979088 | 150710862116 | Validate shared skills, agent profiles and CI diagnostics | failure | 0 | empty | 0 |
| 48998981705 | 150710866674 | Validate shared skills, agent profiles and CI diagnostics | failure | 0 | empty | 0 |
| 48998979131 | 150710862236 | build-debug-apk | failure | 0 | empty | 0 |

Additional PR event runs 48998981675, 48998981705 and 48998981611 also returned jobs with empty step arrays. The jobs/log endpoint returned `BlobNotFound` for inspected logs.

The jobs above were marked completed within approximately two seconds after their recorded start. The key evidence is runner ID zero, empty runner name and no steps.

## Classification

- CI runner allocation: **BLOCKED / NOT ALLOCATED** for the inspected jobs.
- Python test suite: **NOT EXECUTED / UNVERIFIED**.
- Android Gradle build: **NOT EXECUTED / UNVERIFIED**.
- Source-level failure: **NOT ESTABLISHED**.
- APK artifact: no successful build evidence was retrieved.

## Factory change

Added `factory/scripts/classify_actions_job.py` and tests. The classifier distinguishes:
- `WAITING_FOR_RUNNER`
- `RUNNER_NOT_ALLOCATED`
- `INSUFFICIENT_EVIDENCE`
- `STEP_FAILURE`
- `PASSED`

It never treats an empty step list as a pass. It makes no network calls and cannot administer runners.

## Safety

No repository settings, runner groups, secrets, billing, protected branches, release branches, signing credentials or production artifacts were changed. No self-hosted runner was created. No PR was merged.

## Next required action

A repository administrator must inspect Actions availability, runner allocation, and any applicable organization/repository runner restrictions in GitHub Settings. This integration does not expose those administrative settings, so the factory cannot safely repair runner allocation itself. Once a runner is available, rerun the workflow and collect real step logs before changing application code.
