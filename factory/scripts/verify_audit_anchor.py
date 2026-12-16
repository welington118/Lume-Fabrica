#!/usr/bin/env python3
"""Append and verify a tamper-evident SQLite audit chain against an external checkpoint.

The checkpoint must be obtained from an independently authenticated, separately
administered store. This module does not contact that store or authenticate users.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import sqlite3
import sys
from pathlib import Path

ZERO = "0" * 64
EVENT_TYPES = {"WORKER_REGISTERED", "WORKER_REVOKED", "TASK_AUTHORIZED", "ATTEMPT_RESERVED",
               "PLAN_CREATED", "REVIEW_RECORDED", "EXECUTION_BLOCKED"}

def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

def _connect(path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(str(path), timeout=15, isolation_level=None)
    db.execute("PRAGMA busy_timeout=15000")
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=FULL")
    db.execute("""CREATE TABLE IF NOT EXISTS audit_events (
      sequence INTEGER PRIMARY KEY,
      event_json TEXT NOT NULL,
      previous_hash TEXT NOT NULL,
      event_hash TEXT NOT NULL UNIQUE
    )""")
    return db

def _checkpoint(db):
    row = db.execute("SELECT sequence,event_hash FROM audit_events ORDER BY sequence DESC LIMIT 1").fetchone()
    return {"schema_version": 1, "sequence": row[0], "head_sha256": row[1]} if row else {
        "schema_version": 1, "sequence": 0, "head_sha256": ZERO
    }

def verify_chain(db, trusted_checkpoint):
    if not isinstance(trusted_checkpoint, dict) or set(trusted_checkpoint) != {"schema_version","sequence","head_sha256"}:
        raise ValueError("invalid external checkpoint contract")
    if trusted_checkpoint["schema_version"] != 1 or type(trusted_checkpoint["sequence"]) is not int or trusted_checkpoint["sequence"] < 0:
        raise ValueError("invalid checkpoint version or sequence")
    head = ZERO
    expected_sequence = 1
    for sequence, event_json, previous_hash, event_hash in db.execute(
        "SELECT sequence,event_json,previous_hash,event_hash FROM audit_events ORDER BY sequence"
    ):
        if sequence != expected_sequence or previous_hash != head:
            raise ValueError("audit chain sequence or predecessor mismatch")
        try:
            event = json.loads(event_json)
        except json.JSONDecodeError as exc:
            raise ValueError("audit event JSON is corrupt") from exc
        calculated = hashlib.sha256(_canonical({"sequence":sequence,"event":event,"previous_hash":head})).hexdigest()
        if calculated != event_hash:
            raise ValueError("audit event hash mismatch")
        head = event_hash
        expected_sequence += 1
    actual = {"schema_version":1,"sequence":expected_sequence-1,"head_sha256":head}
    if actual != trusted_checkpoint:
        raise ValueError("external checkpoint mismatch: possible truncation, rollback or divergent history")
    return actual

def append_event(db, event, trusted_checkpoint):
    if not isinstance(event, dict) or set(event) != {"event_type","actor_id","subject_id","details"}:
        raise ValueError("event must contain exactly event_type, actor_id, subject_id and details")
    if event["event_type"] not in EVENT_TYPES:
        raise ValueError("unsupported audit event type")
    for key in ("actor_id","subject_id"):
        if not isinstance(event[key], str) or not event[key] or len(event[key]) > 128:
            raise ValueError(key + " must be a non-empty identifier of at most 128 characters")
    if not isinstance(event["details"], dict):
        raise ValueError("details must be an object")
    if len(_canonical(event)) > 8192:
        raise ValueError("audit event exceeds 8 KiB")
    db.execute("BEGIN IMMEDIATE")
    try:
        current = verify_chain(db, trusted_checkpoint)
        sequence = current["sequence"] + 1
        previous = current["head_sha256"]
        event_hash = hashlib.sha256(_canonical({"sequence":sequence,"event":event,"previous_hash":previous})).hexdigest()
        db.execute("INSERT INTO audit_events(sequence,event_json,previous_hash,event_hash) VALUES(?,?,?,?)",
                   (sequence,_canonical(event).decode("utf-8"),previous,event_hash))
        db.execute("COMMIT")
        return {"schema_version":1,"sequence":sequence,"head_sha256":event_hash}
    except Exception:
        db.rollback()
        raise

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("verify","append"):
        item = sub.add_parser(name)
        item.add_argument("--db", type=Path, required=True)
        item.add_argument("--checkpoint", type=Path, required=True, help="checkpoint retrieved from independent trusted storage")
        if name == "append":
            item.add_argument("--event", type=Path, required=True)
    args = parser.parse_args(argv)
    db = None
    try:
        checkpoint = json.loads(args.checkpoint.read_text(encoding="utf-8"))
        db = _connect(args.db)
        if args.command == "verify":
            result = verify_chain(db, checkpoint)
        else:
            event = json.loads(args.event.read_text(encoding="utf-8"))
            result = append_event(db, event, checkpoint)
        print(json.dumps(result, indent=2))
        return 0
    except (OSError,json.JSONDecodeError,ValueError,sqlite3.Error) as exc:
        print("AUDIT_CHAIN_BLOCKED: " + str(exc), file=sys.stderr)
        return 2
    finally:
        if db is not None:
            db.close()

if __name__ == "__main__":
    raise SystemExit(main())
