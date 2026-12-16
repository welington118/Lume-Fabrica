# Failure diagnosis and bounded repair controller

## Purpose

Convert structured CI evidence into a conservative diagnosis. This first controller is intentionally a classifier and report generator only: it does not execute commands, contact workers, edit source files, create commits, or start repair attempts.

## Evidence contract

Use `factory/orchestration/test-evidence.schema.json`. Keep run/job identifiers, conclusion, step summaries, log availability and a short sanitized excerpt. Do not place secrets, tokens, environment values, private user data or arbitrary commands in evidence.

## Classification

- `INSUFFICIENT_EVIDENCE`: no steps and no logs. This is not proof of an infrastructure failure or source defect.
- `INCOMPLETE_RUN_EVIDENCE`: some evidence exists, but the cause cannot be assigned.
- `INFRASTRUCTURE`: runner/service/network/capacity indicators.
- `MISSING_CAPABILITY`: required SDK, toolchain or device unavailable.
- `DEPENDENCY_OR_TOOLCHAIN`: dependency resolution or toolchain installation issue.
- `LICENSE_BLOCKER`: missing, incompatible or restrictive license evidence.
- `SOURCE_OR_TEST_FAILURE`: recognizable compile/test failure. This permits only preparation of a repair plan, not execution.
- `UNCLASSIFIED_STEP_FAILURE` / `UNDETERMINED`: require independent inspection.

## Repair limits

A source/test diagnosis may proceed to a separate isolated repair planner only after the original logs and baseline commit are preserved. The existing policy permits at most two attempts per failure. Each attempt must declare allowed paths, baseline SHA, patch digest, targeted tests and full regression evidence. Infrastructure, license and missing-capability blockers must not trigger source edits.

## Current repository evidence

The GitHub Actions runs checked for PR #62 returned failed job conclusions but no step summaries and no downloadable job logs in the connector response. The correct classification is therefore `INSUFFICIENT_EVIDENCE`, not a confirmed source-code failure.

## Non-goals and safety

This component is not a sandbox, executor, worker fleet, trusted control plane or autonomous coding agent. It never invokes a shell or interprets task-provided commands. No merge, release, publication, production signing, secrets access or protected-branch write is permitted.
