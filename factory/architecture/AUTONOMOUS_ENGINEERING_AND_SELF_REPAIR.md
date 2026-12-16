# Autonomous engineering and self-repair policy

## Goal

The factory continuously researches public open-source ecosystems, plans work, implements bounded patches in isolated branches, executes every available test on compatible workers, diagnoses failures, attempts limited repairs and reruns targeted plus regression suites. It must preserve project architecture and evidence.

## Self-repair cycle

1. Freeze source commit and create an isolated workspace/branch. Record baseline tree hash and toolchain versions.
2. Discover exact target OS/API/SDK/device requirements and assign only to a worker whose capabilities are verified for that task.
3. Run format, lint, static analysis, unit tests, integration tests, build, runtime/UI tests, security/dependency/license scans and SBOM generation as available.
4. Preserve logs and failed reports before attempting any repair.
5. Classify the failure as source defect, test defect, dependency/toolchain issue, infrastructure failure, missing SDK/device, policy/license blocker or flaky test. Never retry infrastructure failures as if they were source defects.
6. For source/test defects, prepare the smallest patch in the isolated workspace. Never modify protected branches or rewrite unrelated project structure.
7. Run the failing test first, then the affected module suite, then the full regression suite. Compare against baseline and reject patches that introduce new failures.
8. Permit at most two repair attempts per failure. If still failing, quarantine the task and emit a diagnostic report with exact blocker and evidence.
9. A verifier independent from the patch author checks the diff, hashes, provenance, tests, license report and security report.
10. Produce a Draft PR with all evidence. No automatic merge, release, production signing or store publication.

## What can run without human intervention

Public-source discovery, license metadata collection, dependency inventory, code generation in a disposable workspace, static analysis, unit/integration tests, builds on available compatible runners, emulator tests where installed, bounded local repairs, regression tests, report generation and Draft PR creation.

The current repository has planning/validation tools and GitHub Actions test workflows. It does not yet have a fully deployed isolated multi-OS worker fleet, durable trusted control plane, autonomous code-writing agent, device farm or permanent evidence archive. This policy does not claim those systems already exist. Tasks lacking those capabilities must be BLOCKED, not simulated as passed.

## Never autonomous

- modifying protected branches, merging, releasing or publishing;
- production signing, keystore or secret access;
- changing repository permissions, runners, billing or account security;
- changing privacy-sensitive permissions or collecting user/device data;
- executing unreviewed remote scripts or arbitrary commands supplied by a task;
- accepting a worker's own claim as independent test/security approval.

## Multi-platform truthfulness

Track Android, iOS/iPadOS, Windows, macOS, Linux, ChromeOS, watchOS, Wear OS, Garmin, Fitbit, Zepp/Huawei and TV platforms separately. A build on one host is not proof of runtime on another target. Record exact OS version, SDK/toolchain, architecture, device/emulator model, test result and artifact hash. If a required SDK, license, runner or device is unavailable, report the precise BLOCKED state.

## Community research

Prefer official project documentation and release notes first; then upstream GitHub/GitLab/Codeberg/sourcehut repositories, F-Droid, distro package metadata, maintainer forums, issue trackers and established technical communities. Community posts are discovery leads, not proof of security, support or license. Verify every adopted artifact against upstream source, immutable version and license text.

## Preservation guarantees

Every task records base commit, changed paths, diff size, test evidence, rollback reference and final status. Changes outside declared scope fail closed. Keep the old working implementation until the replacement passes the required regression suite. Do not label unavailable tests as passed.
