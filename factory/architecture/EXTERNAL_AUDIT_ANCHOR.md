# External audit checkpoint and tamper-evident event chain

## Implemented scope

`factory/scripts/verify_audit_anchor.py` stores a sequential SHA-256 hash chain in a local SQLite database. Every event commits a sequence, canonical event JSON and predecessor hash in one `BEGIN IMMEDIATE` transaction. Append requires the caller to supply the latest trusted checkpoint. Verify recomputes the entire chain and compares the exact tail with that checkpoint.

The checkpoint is `{schema_version, sequence, head_sha256}`. A new checkpoint is returned after append and must be published to an independently administered, authenticated, append-only/WORM store. The next append must read the latest checkpoint back from that store. Never trust a checkpoint stored only beside the SQLite database.

## Threat model and limits

- Detects event modification, deletion/truncation, sequence gaps and a database that diverges from the supplied checkpoint.
- A stale checkpoint blocks a second append, helping expose rollback when the external checkpoint has advanced.
- Hash chains do not authenticate event authors or prove that event details are true.
- This code does not sign checkpoints, contact external storage, authenticate callers, provide distributed consensus, or prevent a privileged actor from rolling back both the database and the external checkpoint.
- An attacker able to replace the database and the independently stored checkpoint can rewrite history. The external store therefore needs separate administrative credentials, immutable retention, authenticated writes, monitoring and recovery procedures.
- SQLite is still a single-host local component. Do not treat it as a production distributed control plane or as authorization to execute tasks.

## Required future service

A production control plane must be separately deployed and reviewed. It needs mutually authenticated clients, per-agent identities and revocation, role-based authorization, durable atomic sequence allocation, externally anchored signed checkpoints, WORM retention, anti-rollback recovery, rate limits, audit export, health monitoring and tested disaster recovery. Private signing keys must be held in a managed KMS/HSM and never in the repository or worker environment.

## Event data policy

Only allowlisted event types are accepted. Actor and subject fields are identifiers; event details must be small structured metadata. Never record tokens, credentials, private keys, personal data, raw environment variables or arbitrary command strings. The current reference implementation is a protocol primitive, not a deployed service.

## Safety boundary

No network listener, remote shell, arbitrary command execution, patch application, worker dispatch, secrets access, merge, release or publication is introduced.
