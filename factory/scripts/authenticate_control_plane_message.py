#!/usr/bin/env python3
"""Verify worker-signed control-plane messages and atomically consume coordinator nonces."""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import re
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from factory.scripts.validate_control_plane_message import MessageError, validate_message
from factory.scripts.validate_worker_registry import RegistryError, validate_registry

WORKER_MESSAGE_TYPES = {
    "HEARTBEAT", "CAPABILITY_REPORT", "LEASE_REQUEST", "LEASE_ACCEPT",
    "TASK_RESULT", "QUARANTINE_NOTICE", "REVOCATION_NOTICE",
}
SHA_RE = re.compile(r"^[a-f0-9]{64}$")
NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{32,256}$")
FORBIDDEN_KEYS = {
    "command", "shell", "script", "executable", "environment", "secret",
    "token", "private_key", "password", "credential", "access_key",
}

class AuthenticationError(ValueError):
    pass


def _time(value, label):
    if not isinstance(value, str):
        raise AuthenticationError(f"{label} must be timezone-aware ISO-8601")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise AuthenticationError(f"{label} must be timezone-aware ISO-8601") from exc
    if parsed.tzinfo is None:
        raise AuthenticationError(f"{label} must include timezone")
    return parsed.astimezone(timezone.utc)


def canonical_signed_bytes(message):
    """Canonical JSON of the complete message, excluding only auth.signature."""
    if not isinstance(message, dict) or not isinstance(message.get("auth"), dict):
        raise AuthenticationError("message/auth object is required")
    unsigned = dict(message)
    auth = dict(message["auth"])
    if "signature" not in auth:
        raise AuthenticationError("auth.signature is required")
    auth.pop("signature")
    unsigned["auth"] = auth
    return json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _reject_forbidden_payload(value, path="payload"):
    if isinstance(value, dict):
        for key, nested in value.items():
            if str(key).lower() in FORBIDDEN_KEYS:
                raise AuthenticationError(f"{path}.{key} is prohibited in a control-plane payload")
            _reject_forbidden_payload(nested, f"{path}.{key}")
    elif isinstance(value, list):
        for index, nested in enumerate(value):
            _reject_forbidden_payload(nested, f"{path}[{index}]")


def initialize_store(connection):
    connection.execute("""
        CREATE TABLE IF NOT EXISTS control_plane_nonces (
            nonce TEXT PRIMARY KEY,
            worker_id TEXT NOT NULL,
            principal_id TEXT NOT NULL,
            audience TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            consumed_at TEXT,
            consumed_message_id TEXT UNIQUE
        )
    """)
    connection.execute("""
        CREATE TABLE IF NOT EXISTS control_plane_messages (
            message_id TEXT PRIMARY KEY,
            nonce TEXT NOT NULL UNIQUE,
            worker_id TEXT NOT NULL,
            principal_id TEXT NOT NULL,
            message_type TEXT NOT NULL,
            payload_sha256 TEXT NOT NULL,
            signed_bytes_sha256 TEXT NOT NULL,
            consumed_at TEXT NOT NULL
        )
    """)
    connection.commit()


def message_audience(message_type, worker_id):
    return f"lume-factory-control-plane:{message_type}:{worker_id}"


def issue_nonce(connection, nonce, worker_id, principal_id, audience, expires_at):
    """Insert a coordinator-issued nonce. Caller authentication is an external prerequisite."""
    if not isinstance(nonce, str) or not NONCE_RE.fullmatch(nonce):
        raise AuthenticationError("nonce format is invalid")
    for label, value in (("worker_id", worker_id), ("principal_id", principal_id), ("audience", audience)):
        if not isinstance(value, str) or not value or len(value) > 256:
            raise AuthenticationError(f"{label} is required and must be bounded")
    _time(expires_at, "expires_at")
    connection.execute("BEGIN IMMEDIATE")
    try:
        connection.execute(
            "INSERT INTO control_plane_nonces(nonce,worker_id,principal_id,audience,expires_at) VALUES(?,?,?,?,?)",
            (nonce, worker_id, principal_id, audience, expires_at),
        )
        connection.commit()
    except sqlite3.IntegrityError as exc:
        connection.rollback()
        raise AuthenticationError("nonce already issued; duplicate issuance refused") from exc
    except Exception:
        connection.rollback()
        raise


def _trusted_worker(registry_bytes, key_policy_bytes, key_bundle, worker_id, fingerprint, current):
    try:
        registry = json.loads(registry_bytes.decode("utf-8"))
        policy = json.loads(key_policy_bytes.decode("utf-8"))
        registry_result = validate_registry(registry)
    except (UnicodeDecodeError, json.JSONDecodeError, RegistryError) as exc:
        raise AuthenticationError("trusted registry validation failed: " + str(exc)) from exc
    if not isinstance(policy, dict) or set(policy) != {"schema_version", "workers"} or policy.get("schema_version") != 1:
        raise AuthenticationError("invalid trusted worker key policy")
    if not isinstance(key_bundle, dict) or set(key_bundle) != {"schema_version", "workers"} or key_bundle.get("schema_version") != 1:
        raise AuthenticationError("invalid trusted public-key bundle")
    worker_records = [item for item in registry_result["workers"] if item["worker_id"] == worker_id]
    if len(worker_records) != 1 or worker_records[0]["trust_state"] != "READY_FOR_TASK":
        raise AuthenticationError("worker is not independently recorded as READY_FOR_TASK")
    if worker_records[0]["subject_key_sha256"] != fingerprint:
        raise AuthenticationError("message key fingerprint differs from the worker registry")
    policy_workers = [item for item in policy["workers"] if isinstance(item, dict) and item.get("worker_id") == worker_id]
    if len(policy_workers) != 1 or not isinstance(policy_workers[0].get("keys"), list):
        raise AuthenticationError("worker is missing or duplicated in the trusted key policy")
    matching = [item for item in policy_workers[0]["keys"] if isinstance(item, dict) and item.get("fingerprint_sha256") == fingerprint]
    if len(matching) != 1:
        raise AuthenticationError("worker key is not uniquely present in the key policy")
    key_policy = matching[0]
    if key_policy.get("status") != "ACTIVE":
        raise AuthenticationError("worker key is retired or revoked")
    if _time(key_policy.get("not_before"), "key.not_before") > current or _time(key_policy.get("not_after"), "key.not_after") <= current:
        raise AuthenticationError("worker key is outside its validity window")
    bundle_workers = [item for item in key_bundle["workers"] if isinstance(item, dict) and item.get("worker_id") == worker_id]
    if len(bundle_workers) != 1:
        raise AuthenticationError("worker public key is missing or duplicated in trusted key bundle")
    key = bundle_workers[0]
    if set(key) != {"worker_id", "fingerprint_sha256", "public_key_pem"} or key["fingerprint_sha256"] != fingerprint:
        raise AuthenticationError("trusted public-key bundle fields or fingerprint do not match")
    pem = key["public_key_pem"]
    if not isinstance(pem, str) or len(pem) > 4096:
        raise AuthenticationError("trusted public key PEM is invalid")
    try:
        public_key = serialization.load_pem_public_key(pem.encode("ascii"))
    except (ValueError, TypeError, UnicodeEncodeError) as exc:
        raise AuthenticationError("trusted public key PEM cannot be loaded") from exc
    if not isinstance(public_key, Ed25519PublicKey):
        raise AuthenticationError("only Ed25519 public keys are accepted")
    der = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if hashlib.sha256(der).hexdigest() != fingerprint:
        raise AuthenticationError("trusted public key does not match its pinned fingerprint")
    return public_key


def authenticate_and_consume(message, registry_bytes, key_policy_bytes, key_bundle,
                             connection, now=None):
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        raise AuthenticationError("verification clock must be timezone-aware")
    current = current.astimezone(timezone.utc)
    try:
        structural = validate_message(message, now=current)
    except MessageError as exc:
        raise AuthenticationError("control-plane message rejected: " + str(exc)) from exc
    if message["message_type"] not in WORKER_MESSAGE_TYPES:
        raise AuthenticationError("this verifier accepts worker-originated messages only")
    worker_id, principal_id = message["worker_id"], message["principal_id"]
    if principal_id != worker_id:
        raise AuthenticationError("worker-originated message principal must match worker_id")
    _reject_forbidden_payload(message["payload"])
    fingerprint = message["auth"]["key_fingerprint_sha256"]
    public_key = _trusted_worker(registry_bytes, key_policy_bytes, key_bundle, worker_id, fingerprint, current)
    try:
        signature = base64.b64decode(message["auth"]["signature"], validate=True)
    except (binascii.Error, ValueError) as exc:
        raise AuthenticationError("signature is not valid base64") from exc
    if len(signature) != 64:
        raise AuthenticationError("Ed25519 signature must contain exactly 64 bytes")
    signed_bytes = canonical_signed_bytes(message)
    try:
        public_key.verify(signature, signed_bytes)
    except InvalidSignature as exc:
        raise AuthenticationError("Ed25519 signature verification failed") from exc

    nonce, message_id = message["nonce"], message["message_id"]
    audience = message_audience(message["message_type"], worker_id)
    signed_digest = hashlib.sha256(signed_bytes).hexdigest()
    payload_digest = hashlib.sha256(json.dumps(message["payload"], sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()
    consumed_at = current.isoformat()
    connection.execute("BEGIN IMMEDIATE")
    try:
        row = connection.execute(
            "SELECT worker_id,principal_id,audience,expires_at,consumed_at FROM control_plane_nonces WHERE nonce=?",
            (nonce,),
        ).fetchone()
        if row is None:
            raise AuthenticationError("nonce was not issued by the trusted coordinator")
        nonce_worker, nonce_principal, nonce_audience, nonce_expiry, nonce_consumed = row
        if nonce_worker != worker_id or nonce_principal != principal_id or nonce_audience != audience:
            raise AuthenticationError("nonce is not bound to this worker, principal and message audience")
        if _time(nonce_expiry, "nonce.expires_at") <= current:
            raise AuthenticationError("coordinator nonce has expired")
        if nonce_consumed is not None:
            raise AuthenticationError("coordinator nonce has already been consumed")
        connection.execute(
            "UPDATE control_plane_nonces SET consumed_at=?,consumed_message_id=? WHERE nonce=? AND consumed_at IS NULL",
            (consumed_at, message_id, nonce),
        )
        if connection.execute("SELECT changes()").fetchone()[0] != 1:
            raise AuthenticationError("nonce consumption conflict")
        connection.execute(
            """INSERT INTO control_plane_messages
               (message_id,nonce,worker_id,principal_id,message_type,payload_sha256,signed_bytes_sha256,consumed_at)
               VALUES(?,?,?,?,?,?,?,?)""",
            (message_id, nonce, worker_id, principal_id, message["message_type"], payload_digest, signed_digest, consumed_at),
        )
        connection.commit()
    except sqlite3.IntegrityError as exc:
        connection.rollback()
        raise AuthenticationError("duplicate message_id or nonce; replay refused") from exc
    except Exception:
        connection.rollback()
        raise

    return {
        "authenticated": True,
        "signature_verified": True,
        "worker_id": worker_id,
        "principal_id": principal_id,
        "message_id": message_id,
        "message_type": message["message_type"],
        "signed_bytes_sha256": signed_digest,
        "payload_sha256": payload_digest,
        "nonce_consumed": True,
        "replay_protected": True,
        "registry_snapshot_sha256": hashlib.sha256(registry_bytes).hexdigest(),
        "key_policy_sha256": hashlib.sha256(key_policy_bytes).hexdigest(),
        "message_structure_sha256": structural["message_sha256"],
        "message_accepted_for_processing": True,
        "worker_contacted": False,
        "task_dispatched": False,
        "code_executed": False,
        "auto_merge_or_release": False,
        "warning": "Local verification only. Coordinator nonce issuance, trusted snapshot distribution, database durability/access control and rollback protection must be provided by an independent authenticated control plane before production use."
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--message", type=Path, required=True)
    parser.add_argument("--registry", type=Path, required=True)
    parser.add_argument("--key-policy", type=Path, required=True)
    parser.add_argument("--key-bundle", type=Path, required=True)
    parser.add_argument("--nonce-db", type=Path, required=True)
    args = parser.parse_args(argv)
    connection = None
    try:
        message = json.loads(args.message.read_text(encoding="utf-8"))
        registry_bytes = args.registry.read_bytes()
        policy_bytes = args.key_policy.read_bytes()
        key_bundle = json.loads(args.key_bundle.read_text(encoding="utf-8"))
        connection = sqlite3.connect(str(args.nonce_db), timeout=10, isolation_level=None)
        initialize_store(connection)
        result = authenticate_and_consume(message, registry_bytes, policy_bytes, key_bundle, connection)
    except (OSError, json.JSONDecodeError, AuthenticationError, sqlite3.Error) as exc:
        print("CONTROL_PLANE_AUTH_BLOCKED: " + str(exc), file=sys.stderr)
        return 2
    finally:
        if connection is not None:
            connection.close()
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
