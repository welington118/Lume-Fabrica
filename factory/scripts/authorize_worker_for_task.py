#!/usr/bin/env python3
"""Offline, fail-closed authorization gate joining pinned registry, key policy, Ed25519 and one-time SQLite nonces."""
from __future__ import annotations
import argparse
import hashlib
import json
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

from factory.scripts.validate_execution_contracts import ContractError, validate_task_envelope
from factory.scripts.validate_worker_registry import RegistryError, validate_registry
from factory.scripts.verify_worker_identity_challenge import ChallengeError, verify_challenge

class AuthorizationError(ValueError):
    pass

def _time(value, label):
    if not isinstance(value, str):
        raise AuthorizationError(f"{label} must be an ISO-8601 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise AuthorizationError(f"{label} must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise AuthorizationError(f"{label} must include timezone")
    return parsed.astimezone(timezone.utc)

def initialize_nonce_store(connection):
    """Create the local nonce table. Production callers must place it on trusted durable storage."""
    connection.execute("""
        CREATE TABLE IF NOT EXISTS worker_nonces (
            nonce TEXT PRIMARY KEY,
            worker_id TEXT NOT NULL,
            audience TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            consumed_at TEXT
        )
    """)
    connection.commit()

def issue_nonce(connection, nonce, worker_id, audience, expires_at):
    """Insert a coordinator-issued nonce; caller must authenticate and authorize issuance."""
    if not isinstance(nonce, str) or len(nonce) < 32:
        raise AuthorizationError("nonce must contain at least 32 characters")
    if not isinstance(worker_id, str) or not worker_id or not isinstance(audience, str) or not audience:
        raise AuthorizationError("worker_id and audience are required")
    _time(expires_at, "expires_at")
    try:
        connection.execute(
            "INSERT INTO worker_nonces(nonce,worker_id,audience,expires_at,consumed_at) VALUES(?,?,?,?,NULL)",
            (nonce, worker_id, audience, expires_at),
        )
        connection.commit()
    except sqlite3.IntegrityError as exc:
        connection.rollback()
        raise AuthorizationError("nonce already exists; refusing duplicate issuance") from exc

def _trusted_key(policy, worker_id, fingerprint, now):
    if not isinstance(policy, dict) or set(policy) != {"schema_version", "workers"} or policy.get("schema_version") != 1:
        raise AuthorizationError("invalid key policy document")
    matches = [item for item in policy["workers"] if isinstance(item, dict) and item.get("worker_id") == worker_id]
    if len(matches) != 1:
        raise AuthorizationError("worker missing or duplicated in trusted key policy")
    keys = matches[0].get("keys")
    if not isinstance(keys, list):
        raise AuthorizationError("worker key list is invalid")
    matching = [key for key in keys if isinstance(key, dict) and key.get("fingerprint_sha256") == fingerprint]
    if len(matching) != 1:
        raise AuthorizationError("challenge key is not uniquely registered")
    key = matching[0]
    if key.get("status") != "ACTIVE":
        raise AuthorizationError("worker key is revoked or retired")
    if _time(key.get("not_before"), "key.not_before") > now or _time(key.get("not_after"), "key.not_after") <= now:
        raise AuthorizationError("worker key is outside its validity window")
    return True

def authorize_worker_for_task(registry_bytes, key_policy_bytes, challenge, task, connection,
                              expected_registry_sha256, expected_key_policy_sha256, now=None):
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        raise AuthorizationError("authorization time must include timezone")
    current = current.astimezone(timezone.utc)
    if hashlib.sha256(registry_bytes).hexdigest() != expected_registry_sha256:
        raise AuthorizationError("registry snapshot digest does not match trusted pin")
    if hashlib.sha256(key_policy_bytes).hexdigest() != expected_key_policy_sha256:
        raise AuthorizationError("key policy digest does not match trusted pin")
    try:
        registry = json.loads(registry_bytes.decode("utf-8"))
        key_policy = json.loads(key_policy_bytes.decode("utf-8"))
        registry_result = validate_registry(registry)
        validate_task_envelope(task)
    except (UnicodeDecodeError, json.JSONDecodeError, RegistryError, ContractError) as exc:
        raise AuthorizationError("trusted input validation failed: " + str(exc)) from exc
    worker_id = challenge.get("worker_id") if isinstance(challenge, dict) else None
    task_id = task["task_id"]
    audience = f"lume-factory-task:{task_id}:{task['source_commit']}"
    records = [item for item in registry_result["workers"] if item["worker_id"] == worker_id]
    if len(records) != 1 or records[0]["trust_state"] != "READY_FOR_TASK":
        raise AuthorizationError("worker is not independently recorded as READY_FOR_TASK")
    fingerprint = challenge.get("public_key_sha256")
    if fingerprint != records[0]["subject_key_sha256"]:
        raise AuthorizationError("challenge fingerprint does not match registered worker key")
    _trusted_key(key_policy, worker_id, fingerprint, current)

    # Hold a write reservation across lookup, signature verification and consumption.
    # BEGIN IMMEDIATE serializes competing consumers on this SQLite database.
    connection.execute("BEGIN IMMEDIATE")
    try:
        row = connection.execute(
            "SELECT nonce,worker_id,audience,expires_at,consumed_at FROM worker_nonces WHERE nonce=?",
            (challenge.get("nonce"),),
        ).fetchone()
        if row is None:
            raise AuthorizationError("nonce was not issued by the trusted coordinator")
        nonce, nonce_worker, nonce_audience, nonce_expiry, consumed_at = row
        if consumed_at is not None:
            raise AuthorizationError("nonce has already been consumed")
        if nonce_worker != worker_id or nonce_audience != audience:
            raise AuthorizationError("nonce is not bound to this worker and task")
        if _time(nonce_expiry, "nonce.expires_at") <= current:
            raise AuthorizationError("nonce has expired")
        try:
            proof = verify_challenge(challenge, nonce, audience, now=current)
        except ChallengeError as exc:
            raise AuthorizationError("Ed25519 proof rejected: " + str(exc)) from exc
        updated = connection.execute(
            "UPDATE worker_nonces SET consumed_at=? WHERE nonce=? AND consumed_at IS NULL",
            (current.isoformat(), nonce),
        )
        if updated.rowcount != 1:
            raise AuthorizationError("nonce consumption conflict; retry with a new challenge")
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    return {
        "authorized_for_task": True,
        "worker_id": worker_id,
        "task_id": task_id,
        "source_commit": task["source_commit"],
        "key_fingerprint_sha256": fingerprint,
        "identity_proof": proof,
        "registry_snapshot_sha256": expected_registry_sha256,
        "key_policy_sha256": expected_key_policy_sha256,
        "nonce_consumed": True,
        "dispatch_started": False,
        "worker_contacted": False,
        "code_executed": False,
        "auto_merge_or_release": False,
        "warning": "This local authorization gate is not a production control plane. Registry and key-policy pins must come from an independent trusted channel; SQLite must be durable, access-controlled and protected against rollback. Authorization does not dispatch or execute tasks."
    }

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("registry", "key-policy", "challenge", "task", "nonce-db", "expected-registry-sha256", "expected-key-policy-sha256"):
        parser.add_argument("--" + name, required=True, type=Path if name in {"registry","key-policy","challenge","task","nonce-db"} else str)
    args = parser.parse_args(argv)
    try:
        registry_bytes = args.registry.read_bytes()
        policy_bytes = args.key_policy.read_bytes()
        challenge = json.loads(args.challenge.read_text(encoding="utf-8"))
        task = json.loads(args.task.read_text(encoding="utf-8"))
        connection = sqlite3.connect(str(args.nonce_db), timeout=10, isolation_level=None)
        initialize_nonce_store(connection)
        result = authorize_worker_for_task(
            registry_bytes, policy_bytes, challenge, task, connection,
            args.expected_registry_sha256, args.expected_key_policy_sha256,
        )
    except (OSError, json.JSONDecodeError, AuthorizationError, sqlite3.Error, RegistryError, ContractError) as exc:
        print("DENIED: " + str(exc), file=sys.stderr)
        return 2
    finally:
        if "connection" in locals():
            connection.close()
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
