# Lume Factory Skill Registry

This directory is a metadata catalog, not an execution engine. Adding a skill never installs or runs upstream code.

## Admission lifecycle

`DISCOVERED → REVIEW_REQUIRED → VALIDATED → AVAILABLE`

Any unresolved license/provenance or compatibility issue remains blocked. A security finding can move a record to `REVOKED`. Only a reviewed skill with immutable source provenance, current evidence, a compatibility matrix, tests and a restricted execution contract may be marked `AVAILABLE`.

## Required evidence

- Exact upstream URL, release tag and immutable 40/64-character source commit.
- SPDX license identifier; preserve the actual license text, notices and source archive before adoption.
- Verification date no older than 90 days, with HTTPS evidence links.
- Explicit platform/version compatibility, security review and reproducible tests.
- Relative entrypoint and write scope; no path traversal, network or secret access by default.

## Validate

From repository root:

```sh
python -m unittest factory.tests.test_skill_registry
python factory/scripts/validate_skill_registry.py
```

The validator uses only Python's standard library. It validates metadata and policy gates; it does not prove that a tool is safe, execute it, scan its dependencies or certify legal compatibility. The current SPDX allowlist is intentionally conservative; compound expressions and identifiers outside the reviewed set remain blocked until the registry parser/list is deliberately expanded. Human review remains mandatory for licensing and security decisions. An empty catalog is intentional until candidates have been pinned and evidenced.
