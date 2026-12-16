#!/usr/bin/env python3
"""Validate a local worker-registration event ledger; never authenticates or contacts workers."""
from __future__ import annotations
import argparse, hashlib, json, re, sys
from datetime import datetime
from pathlib import Path

ZERO_HASH = "0" * 64
SHA64 = re.compile(r"^[a-f0-9]{64}$")
WORKER_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
EVENT_FIELDS = {"sequence","event_type","actor_id","occurred_at","subject_key_sha256","evidence_ref","evidence_sha256","previous_event_sha256","event_sha256"}
EVENTS = {"ENROLLMENT_REQUESTED","IDENTITY_VERIFIED","PREFLIGHT_VERIFIED","ISOLATION_VERIFIED","DEVICE_VERIFIED","READY_FOR_TASK","QUARANTINED","REVOKED"}

class RegistryError(ValueError):
    pass

def _timestamp(value, label):
    if not isinstance(value, str):
        raise RegistryError(f"{label} must be an ISO-8601 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise RegistryError(f"{label} must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise RegistryError(f"{label} must include a timezone")
    return parsed

def event_digest(event):
    payload = {key: value for key, value in event.items() if key != "event_sha256"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()

def validate_registry(data):
    if not isinstance(data, dict) or set(data) != {"schema_version","workers"} or data.get("schema_version") != 1:
        raise RegistryError("registry must contain only schema_version=1 and workers")
    workers = data["workers"]
    if not isinstance(workers, list):
        raise RegistryError("workers must be an array")
    seen_workers = set()
    results = []
    for worker in workers:
        if not isinstance(worker, dict) or set(worker) != {"worker_id","events"}:
            raise RegistryError("each worker must contain only worker_id and events")
        worker_id = worker["worker_id"]
        if not isinstance(worker_id, str) or not WORKER_ID.fullmatch(worker_id):
            raise RegistryError("invalid worker_id")
        if worker_id in seen_workers:
            raise RegistryError("duplicate worker_id: " + worker_id)
        seen_workers.add(worker_id)
        events = worker["events"]
        if not isinstance(events, list) or not events:
            raise RegistryError(f"{worker_id} must have a non-empty event ledger")
        state, previous_hash, previous_time, subject_key, previous_event_type = "UNREGISTERED", ZERO_HASH, None, None, None
        for expected_sequence, event in enumerate(events, start=1):
            if not isinstance(event, dict) or set(event) != EVENT_FIELDS:
                raise RegistryError(f"{worker_id} event {expected_sequence} has missing or unsupported fields")
            if type(event["sequence"]) is not int or event["sequence"] != expected_sequence:
                raise RegistryError(f"{worker_id} event sequence must be contiguous from 1")
            event_type = event["event_type"]
            if not isinstance(event_type, str) or event_type not in EVENTS:
                raise RegistryError(f"{worker_id} has unsupported event_type")
            actor = event["actor_id"]
            if not isinstance(actor, str) or not WORKER_ID.fullmatch(actor):
                raise RegistryError(f"{worker_id} event has invalid actor_id")
            occurred = _timestamp(event["occurred_at"], f"{worker_id}.occurred_at")
            if previous_time is not None and occurred < previous_time:
                raise RegistryError(f"{worker_id} event timestamps must be monotonic")
            previous_time = occurred
            fingerprint = event["subject_key_sha256"]
            if not isinstance(fingerprint, str) or not SHA64.fullmatch(fingerprint):
                raise RegistryError(f"{worker_id} has invalid subject key fingerprint")
            if subject_key is None:
                subject_key = fingerprint
            elif fingerprint != subject_key:
                raise RegistryError(f"{worker_id} subject key fingerprint changed; re-enrollment required")
            for field in ("evidence_sha256","previous_event_sha256","event_sha256"):
                if not isinstance(event[field], str) or not SHA64.fullmatch(event[field]):
                    raise RegistryError(f"{worker_id} has invalid {field}")
            if not isinstance(event["evidence_ref"], str) or not event["evidence_ref"].strip() or len(event["evidence_ref"]) > 512:
                raise RegistryError(f"{worker_id} has invalid evidence_ref")
            if event["previous_event_sha256"] != previous_hash:
                raise RegistryError(f"{worker_id} event chain predecessor mismatch")
            calculated = event_digest(event)
            if event["event_sha256"] != calculated:
                raise RegistryError(f"{worker_id} event digest mismatch")
            if event_type == "ENROLLMENT_REQUESTED":
                allowed, next_state = state == "UNREGISTERED" and expected_sequence == 1, "UNREGISTERED"
            elif event_type == "IDENTITY_VERIFIED":
                allowed, next_state = state == "UNREGISTERED" and previous_event_type == "ENROLLMENT_REQUESTED" and actor != worker_id, "IDENTITY_VERIFIED"
            elif event_type == "PREFLIGHT_VERIFIED":
                allowed, next_state = state == "IDENTITY_VERIFIED", "PREFLIGHT_VERIFIED"
            elif event_type == "ISOLATION_VERIFIED":
                allowed, next_state = state == "PREFLIGHT_VERIFIED", "ISOLATION_VERIFIED"
            elif event_type == "DEVICE_VERIFIED":
                allowed, next_state = state == "ISOLATION_VERIFIED", "DEVICE_VERIFIED"
            elif event_type == "READY_FOR_TASK":
                allowed, next_state = state in {"ISOLATION_VERIFIED","DEVICE_VERIFIED"}, "READY_FOR_TASK"
            elif event_type == "QUARANTINED":
                allowed, next_state = state not in {"UNREGISTERED","REVOKED"}, "QUARANTINED"
            else:
                allowed, next_state = state not in {"UNREGISTERED","REVOKED"}, "REVOKED"
            if not allowed:
                raise RegistryError(f"{worker_id} invalid transition {state} -> {event_type}")
            if event_type in {"IDENTITY_VERIFIED","PREFLIGHT_VERIFIED","ISOLATION_VERIFIED","DEVICE_VERIFIED","READY_FOR_TASK","QUARANTINED","REVOKED"} and actor == worker_id:
                raise RegistryError(f"{worker_id} verification events require an independent actor")
            state, previous_hash, previous_event_type = next_state, calculated, event_type
        results.append({"worker_id":worker_id,"trust_state":state,"events_verified":len(events),"subject_key_sha256":subject_key,"last_event_sha256":previous_hash,"eligible_for_dispatch":state == "READY_FOR_TASK"})
    return {"valid":True,"schema_version":1,"workers":results,"worker_count":len(results),"authentication_performed":False,"network_contacted":False,"worker_contacted":False,"execution_started":False,"warning":"Hash-chain integrity is not authentication. Event evidence, actor identity and public-key ownership require independent cryptographic verification by a future trusted control plane."}

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        data = json.loads(args.input.read_text(encoding="utf-8"))
        result = validate_registry(data)
    except (OSError, json.JSONDecodeError, RegistryError) as exc:
        print("INVALID: " + str(exc), file=sys.stderr)
        return 2
    rendered = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
    if args.output: args.output.write_text(rendered, encoding="utf-8")
    else: print(rendered, end="")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
