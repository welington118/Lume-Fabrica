#!/usr/bin/env python3
"""Validate control-plane message structure and freshness; does not authenticate or dispatch."""
from __future__ import annotations
import argparse
import hashlib
import json
import re
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

MESSAGE_TYPES={"REGISTER_REQUEST","HEARTBEAT","CAPABILITY_REPORT","LEASE_REQUEST","LEASE_OFFER","LEASE_ACCEPT","TASK_RESULT","QUARANTINE_NOTICE","REVOCATION_NOTICE"}
NONCE_RE=re.compile(r"^[A-Za-z0-9_-]{32,256}$")
FINGERPRINT_RE=re.compile(r"^[a-f0-9]{64}$")
SIGNATURE_RE=re.compile(r"^[A-Za-z0-9+/]{86,88}={0,2}$")
TOP={"schema_version","message_id","message_type","principal_id","worker_id","issued_at","expires_at","correlation_id","nonce","payload","auth"}

class MessageError(ValueError):
    pass

def _uuid(value,label):
    if not isinstance(value,str):
        raise MessageError(label+" must be a UUID")
    try:
        parsed=uuid.UUID(value)
    except (ValueError,AttributeError) as exc:
        raise MessageError(label+" must be a UUID") from exc
    if str(parsed)!=value.lower():
        raise MessageError(label+" must use canonical UUID form")
    return value.lower()

def _time(value,label):
    if not isinstance(value,str):
        raise MessageError(label+" must be timezone-aware ISO-8601")
    try:
        result=datetime.fromisoformat(value.replace("Z","+00:00"))
    except ValueError as exc:
        raise MessageError(label+" must be timezone-aware ISO-8601") from exc
    if result.tzinfo is None:
        raise MessageError(label+" must include timezone")
    return result.astimezone(timezone.utc)

def canonical_message(message):
    if not isinstance(message,dict) or set(message)!=TOP:
        raise MessageError("message fields do not match the strict protocol contract")
    return json.dumps(message,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode("utf-8")

def validate_message(message,now=None,max_lifetime_seconds=120):
    canonical=canonical_message(message)
    if message["schema_version"]!=1:
        raise MessageError("unsupported protocol version")
    _uuid(message["message_id"],"message_id")
    _uuid(message["correlation_id"],"correlation_id")
    if message["message_type"] not in MESSAGE_TYPES:
        raise MessageError("unsupported message_type")
    for field,limit in (("principal_id",128),("worker_id",64)):
        value=message[field]
        if not isinstance(value,str) or not value or len(value)>limit or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]*",value):
            raise MessageError("invalid "+field)
    issued=_time(message["issued_at"],"issued_at")
    expires=_time(message["expires_at"],"expires_at")
    current=now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        raise MessageError("verification clock must be timezone-aware")
    current=current.astimezone(timezone.utc)
    if expires<=issued or (expires-issued).total_seconds()>max_lifetime_seconds:
        raise MessageError("message lifetime exceeds protocol policy")
    if issued>current or expires<=current:
        raise MessageError("message is not currently valid")
    if not isinstance(message["nonce"],str) or not NONCE_RE.fullmatch(message["nonce"]):
        raise MessageError("nonce format is invalid")
    payload=message["payload"]
    if not isinstance(payload,dict) or len(payload)>32:
        raise MessageError("payload must be a bounded object")
    forbidden={"command","shell","script","executable","environment","secret","token","private_key"}
    if any(str(k).lower() in forbidden for k in payload):
        raise MessageError("payload contains a prohibited execution or secret field")
    auth=message["auth"]
    if not isinstance(auth,dict) or set(auth)!={"algorithm","key_fingerprint_sha256","signature"}:
        raise MessageError("auth fields do not match protocol contract")
    if auth["algorithm"]!="Ed25519":
        raise MessageError("only Ed25519 is accepted by the protocol")
    if not isinstance(auth["key_fingerprint_sha256"],str) or not FINGERPRINT_RE.fullmatch(auth["key_fingerprint_sha256"]):
        raise MessageError("invalid key fingerprint")
    if not isinstance(auth["signature"],str) or not SIGNATURE_RE.fullmatch(auth["signature"]):
        raise MessageError("invalid signature encoding")
    return {
      "valid_structure":True,"protocol_version":1,"message_id":message["message_id"],
      "message_type":message["message_type"],"principal_id":message["principal_id"],
      "worker_id":message["worker_id"],"message_sha256":hashlib.sha256(canonical).hexdigest(),
      "signature_present":True,"signature_verified":False,"nonce_consumed":False,
      "principal_authenticated":False,"authorization_checked":False,
      "worker_contacted":False,"task_dispatched":False,"code_executed":False,
      "warning":"Structural validation only. A trusted gateway must verify Ed25519 over the canonical signed bytes, bind the key to a non-revoked principal, consume the nonce atomically, check RBAC and audit the decision before any control-plane action."
    }

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input",type=Path,required=True)
    args=parser.parse_args(argv)
    try:
        message=json.loads(args.input.read_text(encoding="utf-8"))
        result=validate_message(message)
    except (OSError,json.JSONDecodeError,MessageError) as exc:
        print("CONTROL_PLANE_MESSAGE_BLOCKED: "+str(exc),file=sys.stderr)
        return 2
    print(json.dumps(result,indent=2,ensure_ascii=False))
    return 0

if __name__=="__main__":
    raise SystemExit(main())
