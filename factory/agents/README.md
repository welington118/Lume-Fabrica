# Agent Runtime Contract — Phase 1

## Status

This is a fail-closed contract and validation layer, **not an operational coding agent**. It does not call an LLM, launch a container, execute commands, apply diffs, contact GitHub or create pull requests.

## Task boundary

Every future agent task must identify:
- The exact Lume repository and an existing Issue in that repository.
- An isolated `dev/*` base and a distinct `dev/*` work branch.
- A full immutable base commit SHA.
- Explicit repository-relative allowed paths.
- A named validation profile, never arbitrary shell commands.
- A sandbox contract with network, secrets and production credentials disabled, bounded timeout and write scope no broader than task paths.

## Patch boundary

A future patch receiver must validate every changed path against the task's allowlist before materializing or applying a patch. Path traversal, absolute paths, Windows separators and scope escalation are rejected.

## Required next implementation gates

1. Provision a disposable sandbox runner with no repository secrets and no production credentials.
2. Add a backend adapter for a pinned agent (OpenHands or mini-SWE-agent) behind a provider-neutral interface.
3. Mount only a temporary worktree and explicitly granted paths.
4. Run fixed validation profiles, capture logs and hashes, and tear down the sandbox.
5. Have an independent verifier review the diff and evidence.
6. Create a Draft PR only after all required gates pass.

No model/provider has been installed or selected by this contract. Model API keys, GitHub write tokens, network access and merging remain out of scope.
