#!/usr/bin/env python3
"""Verify an Ed25519 worker challenge offline; no network, dispatch or credential storage."""
from __future__ import annotations
import argparse
import base64
import binascii
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
except ImportError as exc:
    raise SystemExit("cryptography dependency missing; install factory/requirements-crypto.txt") from exc

ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SHA_RE = re.compile(r"^[a-f0-9]{64}$")
FIELDS = {"schema_version","worker_id","challenge_id","nonce","audience","issued_at","expires_at","public_key_pem","public_key_sha256","signature"}

class ChallengeError(ValueError):
    pass

def _time(value, label):
    if not isinstance(value, str):
        raise ChallengeError(f"{label} must be ISO-8601")
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ChallengeError(f"{label} must be ISO-8601") from exc
    if result.tzinfo is None:
        raise ChallengeError(f"{label} must include timezone")
    return result.astimezone(timezone.utc)

def canonical_payload(challenge):
    signed = {key: challenge[key] for key in (
        "schema_version","worker_id","challenge_id","nonce","audience","issued_at","expires_at","public_key_sha256"
    )}
    return json.dumps(signed, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

def verify_challenge(challenge, expected_nonce, expected_audience, now=None, max_lifetime_seconds=300):
    if not isinstance(challenge, dict) or set(challenge) != FIELDS:
        raise ChallengeError("challenge has missing or unsupported fields")
    if challenge["schema_version"] != 1:
        raise ChallengeError("unsupported challenge schema_version")
    worker_id = challenge["worker_id"]
    if not isinstance(worker_id, str) or not ID_RE.fullmatch(worker_id):
        raise ChallengeError("invalid worker_id")
    if not isinstance(challenge["challenge_id"], str) or not 16 <= len(challenge["challenge_id"]) <= 128:
        raise ChallengeError("invalid challenge_id")
    nonce = challenge["nonce"]
    if not isinstance(nonce, str) or not 32 <= len(nonce) <= 256 or not re.fullmatch(r"[A-Za-z0-9_-]+", nonce):
        raise ChallengeError("invalid nonce")
    if not isinstance(expected_nonce, str) or nonce != expected_nonce:
        raise ChallengeError("challenge nonce mismatch (possible replay or wrong challenge)")
    audience = challenge["audience"]
    if not isinstance(audience, str) or not audience or len(audience) > 256 or audience != expected_audience:
        raise ChallengeError("challenge audience mismatch")
    issued = _time(challenge["issued_at"], "issued_at")
    expires = _time(challenge["expires_at"], "expires_at")
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        raise ChallengeError("verification time must include timezone")
    current = current.astimezone(timezone.utc)
    if expires <= issued or (expires - issued).total_seconds() > max_lifetime_seconds:
        raise ChallengeError("challenge lifetime is invalid or exceeds policy")
    if issued > current or expires <= current:
        raise ChallengeError("challenge is not currently valid")
    fingerprint = challenge["public_key_sha256"]
    if not isinstance(fingerprint, str) or not SHA_RE.fullmatch(fingerprint):
        raise ChallengeError("invalid public_key_sha256")
    pem = challenge["public_key_pem"]
    if not isinstance(pem, str) or len(pem) > 4096:
        raise ChallengeError("invalid public_key_pem")
    try:
        public_key = serialization.load_pem_public_key(pem.encode("ascii"))
    except (ValueError, TypeError, UnicodeEncodeError) as exc:
        raise ChallengeError("public key PEM is malformed") from exc
    if not isinstance(public_key, Ed25519PublicKey):
        raise ChallengeError("only Ed25519 public keys are accepted")
    der = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    actual_fingerprint = hashlib.sha256(der).hexdigest()
    if actual_fingerprint != fingerprint:
        raise ChallengeError("public key fingerprint mismatch")
    encoded_signature = challenge["signature"]
    if not isinstance(encoded_signature, str) or len(encoded_signature) > 128:
        raise ChallengeError("invalid signature encoding")
    try:
        signature = base64.b64decode(encoded_signature, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ChallengeError("signature is not valid base64") from exc
    if len(signature) != 64:
        raise ChallengeError("Ed25519 signature must be exactly 64 bytes")
    try:
        public_key.verify(signature, canonical_payload(challenge))
    except InvalidSignature as exc:
        raise ChallengeError("Ed25519 signature verification failed") from exc
    return {
        "valid":True,"schema_version":1,"worker_id":worker_id,"challenge_id":challenge["challenge_id"],
        "public_key_sha256":actual_fingerprint,"algorithm":"Ed25519","signature_verified":True,
        "nonce_matched":True,"audience_matched":True,"challenge_fresh":True,
        "dispatch_authorized":False,"worker_contacted":False,"code_executed":False,
        "warning":"Offline proof-of-possession verification only. The caller must provide a fresh trusted nonce and independently enforce one-time use, registration status, key revocation and task policy."
    }

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input",type=Path,required=True)
    parser.add_argument("--expected-nonce",required=True)
    parser.add_argument("--expected-audience",required=True)
    parser.add_argument("--output",type=Path)
    args=parser.parse_args(argv)
    try:
        challenge=json.loads(args.input.read_text(encoding="utf-8"))
        result=verify_challenge(challenge,args.expected_nonce,args.expected_audience)
    except (OSError,json.JSONDecodeError,ChallengeError) as exc:
        print("INVALID: "+str(exc),file=sys.stderr)
        return 2
    rendered=json.dumps(result,indent=2,ensure_ascii=False)+"\n"
    if args.output: args.output.write_text(rendered,encoding="utf-8")
    else: print(rendered,end="")
    return 0

if __name__=="__main__":
    raise SystemExit(main())
