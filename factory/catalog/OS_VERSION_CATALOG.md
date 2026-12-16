# OS/SDK version catalog

## Files

- `official-os-sources.json`: authoritative vendor documentation URLs watched by the source monitor (Microsoft, Google Android, Apple, LG, Samsung, Amazon, Canonical Ubuntu and Debian).
- `os-version-catalog.json`: curated version/toolchain records with source references and explicit validation status.
- `../scripts/monitor_official_os_sources.py`: checks source availability, HTTP status and content SHA-256.
- `../scripts/validate_os_catalog.py`: offline validation of record IDs, required fields, source references and status vocabulary.

## Local use

From repository root:

```bash
python3 factory/scripts/validate_os_catalog.py
python3 factory/scripts/monitor_official_os_sources.py --output os-catalog-source-report.json
python3 -m unittest discover -s factory/tests -p 'test_*.py' -v
```

The monitor needs outbound HTTPS access. It limits each response to 2 MB and each request to a configurable timeout (default 15 seconds). It does not execute vendor scripts, install SDKs, scrape arbitrary HTML into compatibility claims, or update the catalog automatically.

## Review workflow

1. Monitor checks the official source pages and emits status/hash evidence.
2. A changed hash or unreachable source is a review signal, not proof of a new release or a compatibility regression.
3. A maintainer inspects the official release notes, SDK download page, lifecycle policy and exact device/model requirements.
4. Add or update a record with the exact version, release channel, source ID, date and evidence.
5. Keep preview/beta records separate from stable.
6. Set a tested support level only after the corresponding build/runtime evidence exists.

The GitHub Actions workflow checks sources on factory-branch catalog changes and pull requests; it also defines a monthly schedule (the schedule becomes active only after the workflow is present on the repository default branch). Reports appear in the run summary and a 90-day artifact. GitHub artifact retention is not permanent archival. No source monitor commit, dependency update, SDK installation, signing, publication or merge is automatic.

## Seed coverage

The initial snapshot records selected Microsoft Windows SDK, Android API, Wear OS SDK, Apple Xcode, LG webOS, Samsung Tizen TV, Amazon Vega OS, Ubuntu and Debian versions discovered from official vendor documentation on 2026-12-12. It is deliberately a seed, not a complete inventory of every historical OS release or every device SKU. All seed records remain `DISCOVERED_NOT_BUILD_TESTED`; the catalog must not imply that they have been compiled or tested by this repository.
