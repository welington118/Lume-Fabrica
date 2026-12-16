# GitHub-native quality cycle

## Purpose

The GitHub Actions workflow `.github/workflows/lume-factory-autonomous-quality-cycle.yml` runs the repository-owned factory checks on pushes and pull requests targeting factory branches, and can be started with `workflow_dispatch`.

The controller at `factory/scripts/run_quality_cycle.py` uses a fixed allowlist of commands. It compiles Python sources, runs the factory unit suite, validates the OS catalog and unified project manifest, validates the autonomy policy, checks the cooperative workflow and worker preflight, and parses every JSON file under `factory/`.

## Evidence and failure handling

Every check writes a separate log. The cycle emits:
- `quality-cycle-report.json` with per-check outcome and execution metadata;
- `summary.md` for the Actions job summary;
- `logs/*.log` with command output;
- `sha256-manifest.json` with file sizes and SHA-256 digests.

Artifact upload uses `if: always()`, so failed tests still produce evidence when the runner starts. GitHub Actions artifact retention is configured to 90 days; this is **not permanent archival**. Permanent retention requires a separately provisioned immutable object store or equivalent durable archive and credentials configured by the repository owner.

## Autonomy boundary

This is an automated quality controller, not yet a self-programming worker fleet. It does not generate patches, contact workers, dispatch remote jobs, change source files, read secrets, modify permissions, sign production packages, publish, or merge. Those capabilities require a separately deployed authenticated control plane, isolated workers, trusted model credentials, durable shared storage, independent verification and appropriate device/SDK runners.

A runner allocation failure before the first step is reported as **BLOCKED / no execution evidence**, not as a source-code test failure. A green controller result is not proof of runtime compatibility on every platform; target-specific builds and device tests remain separate gates.
