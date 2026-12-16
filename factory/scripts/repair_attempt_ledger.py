#!/usr/bin/env python3
"""Atomically reserve at most two repair-plan attempts in a local SQLite ledger.

This is a single-host coordination primitive, not a tamper-proof distributed
control plane. It never executes commands or applies patches.
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path
try:
    from .plan_bounded_repair import validate_request, create_plan
except ImportError:  # direct script execution
    from plan_bounded_repair import validate_request, create_plan

SCHEMA = """
CREATE TABLE IF NOT EXISTS failures (
  failure_id TEXT PRIMARY KEY,
  baseline_commit TEXT NOT NULL,
  evidence_sha256 TEXT NOT NULL,
  max_attempts INTEGER NOT NULL CHECK (max_attempts = 2),
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE TABLE IF NOT EXISTS attempts (
  failure_id TEXT NOT NULL REFERENCES failures(failure_id),
  attempt_number INTEGER NOT NULL CHECK (attempt_number IN (1,2)),
  request_sha256 TEXT NOT NULL,
  reserved_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  status TEXT NOT NULL DEFAULT 'RESERVED' CHECK (status IN ('RESERVED','PLAN_RECORDED','ABANDONED')),
  PRIMARY KEY (failure_id, attempt_number),
  UNIQUE (failure_id, request_sha256)
);
"""

def _connect(path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(path), timeout=15, isolation_level=None)
    connection.execute("PRAGMA foreign_keys=ON")
    connection.execute("PRAGMA busy_timeout=15000")
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA synchronous=FULL")
    connection.executescript(SCHEMA)
    return connection

def reserve_attempt(request: dict, ledger_path: str | Path):
    import hashlib
    validate_request(request)
    canonical = json.dumps(request, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    request_hash = hashlib.sha256(canonical).hexdigest()
    db = _connect(Path(ledger_path))
    try:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute(
            "SELECT baseline_commit, evidence_sha256, max_attempts FROM failures WHERE failure_id=?",
            (request["failure_id"],)
        ).fetchone()
        if row is None:
            if request["attempt_number"] != 1:
                raise ValueError("first reservation for a failure must be attempt 1")
            db.execute(
                "INSERT INTO failures(failure_id, baseline_commit, evidence_sha256, max_attempts) VALUES(?,?,?,2)",
                (request["failure_id"], request["baseline_commit"].lower(), request["evidence_sha256"].lower())
            )
            current = 0
        else:
            baseline, evidence, maximum = row
            if baseline != request["baseline_commit"].lower() or evidence != request["evidence_sha256"].lower():
                raise ValueError("failure_id is already bound to a different baseline or evidence digest")
            if maximum != 2:
                raise ValueError("ledger policy mismatch")
            current = db.execute(
                "SELECT COALESCE(MAX(attempt_number),0) FROM attempts WHERE failure_id=?",
                (request["failure_id"],)
            ).fetchone()[0]
        expected = current + 1
        if expected > 2:
            raise ValueError("two-attempt ceiling reached; further attempts are blocked")
        if request["attempt_number"] != expected:
            raise ValueError("attempt number is out of sequence; replay or skipped attempt rejected")
        db.execute(
            "INSERT INTO attempts(failure_id,attempt_number,request_sha256) VALUES(?,?,?)",
            (request["failure_id"], request["attempt_number"], request_hash)
        )
        db.execute("COMMIT")
        plan = create_plan(request)
        plan["ledger_reservation"] = {
            "backend": "local-sqlite",
            "failure_id": request["failure_id"],
            "attempt_number": request["attempt_number"],
            "request_sha256": request_hash,
            "reservation_status": "RESERVED"
        }
        return plan
    except Exception:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise
    finally:
        db.close()

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("request", type=Path)
    parser.add_argument("--ledger", type=Path, required=True, help="path to the local SQLite ledger")
    args = parser.parse_args(argv)
    try:
        request = json.loads(args.request.read_text(encoding="utf-8"))
        result = reserve_attempt(request, args.ledger)
    except (OSError, json.JSONDecodeError, ValueError, sqlite3.Error) as exc:
        print("ATTEMPT_RESERVATION_BLOCKED: " + str(exc), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
