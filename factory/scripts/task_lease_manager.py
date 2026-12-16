#!/usr/bin/env python3
"""Local transactional lease ledger. It never contacts workers or executes tasks."""
from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

ACTIVE = ("OFFERED", "ACCEPTED", "ACTIVE")
TERMINAL = ("COMPLETED", "EXPIRED", "REVOKED", "FAILED")
SCHEMA = """
CREATE TABLE IF NOT EXISTS lease_meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL);
INSERT OR IGNORE INTO lease_meta(key,value) VALUES('fencing_counter',0);
CREATE TABLE IF NOT EXISTS task_leases (
 lease_id TEXT PRIMARY KEY, task_id TEXT NOT NULL, worker_id TEXT NOT NULL,
 worker_fingerprint_sha256 TEXT NOT NULL, source_commit TEXT NOT NULL, target TEXT NOT NULL,
 task_envelope_sha256 TEXT NOT NULL, authorization_policy_sha256 TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('OFFERED','ACCEPTED','ACTIVE','COMPLETED','EXPIRED','REVOKED','FAILED')),
 fencing_token INTEGER NOT NULL UNIQUE, issued_at TEXT NOT NULL, expires_at TEXT NOT NULL,
 ttl_seconds INTEGER NOT NULL, idempotency_key TEXT NOT NULL UNIQUE, request_sha256 TEXT NOT NULL,
 resource_keys_json TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS one_live_lease_per_task
 ON task_leases(task_id) WHERE state IN ('OFFERED','ACCEPTED','ACTIVE');
CREATE TABLE IF NOT EXISTS lease_resource_locks (
 resource_key TEXT PRIMARY KEY, lease_id TEXT NOT NULL REFERENCES task_leases(lease_id)
);
"""
class LeaseError(ValueError):
    pass

def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

def _time(value, label):
    if not isinstance(value, str):
        raise LeaseError(label + " must be timezone-aware ISO-8601")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise LeaseError(label + " must be timezone-aware ISO-8601") from exc
    if parsed.tzinfo is None:
        raise LeaseError(label + " must include timezone")
    return parsed.astimezone(timezone.utc)

def initialize_store(db):
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA busy_timeout=15000")
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=FULL")
    db.executescript(SCHEMA)

def _validate_request(request):
    required = {"schema_version","task_id","worker_id","worker_fingerprint_sha256","source_commit","target",
                "task_envelope_sha256","authorization_policy_sha256","resource_keys","required_capabilities",
                "available_slots","max_concurrent_leases","ttl_seconds","idempotency_key"}
    if not isinstance(request, dict) or set(request) != required or type(request["schema_version"]) is not int or request["schema_version"] != 1:
        raise LeaseError("lease request fields do not match schema version 1")
    try:
        uuid.UUID(request["task_id"])
    except (ValueError, TypeError, AttributeError) as exc:
        raise LeaseError("task_id must be a UUID") from exc
    for key, size in (("worker_fingerprint_sha256",64),("task_envelope_sha256",64),
                      ("authorization_policy_sha256",64),("source_commit",40)):
        value = request[key]
        if not isinstance(value,str) or len(value)!=size or any(c not in "0123456789abcdef" for c in value):
            raise LeaseError(key + " has invalid digest/commit format")
    for key, maximum in (("worker_id",64),("target",96),("idempotency_key",128)):
        value=request[key]
        if not isinstance(value,str) or not value or len(value)>maximum:
            raise LeaseError(key + " is missing or too long")
    if len(request["idempotency_key"]) < 16:
        raise LeaseError("idempotency_key must contain at least 16 characters")
    resources=request["resource_keys"]
    if not isinstance(resources,list) or not resources or len(resources)>32:
        raise LeaseError("resource_keys must be a non-empty list of at most 32 entries")
    if any(not isinstance(x,str) or not x or len(x)>128 for x in resources) or len(set(resources))!=len(resources):
        raise LeaseError("resource_keys must contain unique bounded strings")
    caps=request["required_capabilities"]
    if not isinstance(caps,list) or len(caps)>64 or any(not isinstance(x,str) or not x for x in caps) or len(set(caps))!=len(caps):
        raise LeaseError("required_capabilities must be a unique string list")
    for key, low, high in (("available_slots",0,1024),("max_concurrent_leases",1,1024),("ttl_seconds",15,3600)):
        if type(request[key]) is not int or not low <= request[key] <= high:
            raise LeaseError(key + " is outside its allowed range")
    if request["available_slots"] < 1:
        raise LeaseError("worker reports no available capacity")
    return True

def _validate_gates(request, auth, rbac, worker_record, now):
    if not isinstance(auth,dict) or auth.get("authenticated") is not True or auth.get("signature_verified") is not True or auth.get("nonce_consumed") is not True:
        raise LeaseError("a verified, nonce-consumed worker message is required")
    if auth.get("worker_id") != request["worker_id"] or auth.get("principal_id") != request["worker_id"]:
        raise LeaseError("authenticated worker identity does not match lease request")
    if auth.get("message_type") != "LEASE_ACCEPT":
        raise LeaseError("only an authenticated LEASE_ACCEPT may activate a lease")
    if not isinstance(rbac,dict) or rbac.get("decision") != "ALLOW":
        raise LeaseError("explicit RBAC ALLOW decision is required")
    if rbac.get("action") != "ACCEPT_LEASE" or rbac.get("resource") != "tasks/" + request["task_id"]:
        raise LeaseError("RBAC decision is not bound to this task and action")
    if rbac.get("policy_sha256") != request["authorization_policy_sha256"]:
        raise LeaseError("RBAC policy digest does not match the lease request")
    if not isinstance(worker_record,dict) or worker_record.get("worker_id") != request["worker_id"]:
        raise LeaseError("trusted worker record is missing or mismatched")
    if worker_record.get("trust_state") != "READY_FOR_TASK":
        raise LeaseError("worker is not READY_FOR_TASK")
    if worker_record.get("subject_key_sha256") != request["worker_fingerprint_sha256"]:
        raise LeaseError("worker key fingerprint does not match trusted registration")
    capabilities=worker_record.get("capabilities")
    if not isinstance(capabilities,list) or not set(request["required_capabilities"]).issubset(set(capabilities)):
        raise LeaseError("worker lacks one or more required capabilities")
    trusted_limit=worker_record.get("max_concurrent_leases")
    if type(trusted_limit) is not int or not 1<=trusted_limit<=1024:
        raise LeaseError("trusted worker concurrency limit is missing or invalid")
    if request["max_concurrent_leases"] > trusted_limit or request["available_slots"] > trusted_limit:
        raise LeaseError("requested capacity exceeds the trusted worker concurrency limit")
    return True

def _release_locks(db, lease_id):
    db.execute("DELETE FROM lease_resource_locks WHERE lease_id=?", (lease_id,))

def _expire_due(db, now):
    due=db.execute("SELECT lease_id FROM task_leases WHERE state IN ('OFFERED','ACCEPTED','ACTIVE') AND expires_at<=?",(now.isoformat(),)).fetchall()
    for (lease_id,) in due:
        db.execute("UPDATE task_leases SET state='EXPIRED' WHERE lease_id=?", (lease_id,))
        _release_locks(db,lease_id)

def _expire_due_atomic(db, now):
    """Persist expiry and lock release before the next lease transition."""
    db.execute("BEGIN IMMEDIATE")
    try:
        _expire_due(db, now)
        db.commit()
    except Exception:
        if db.in_transaction:
            db.rollback()
        raise

def _result(row):
    resources=json.loads(row[15])
    return {"schema_version":1,"lease_id":row[0],"task_id":row[1],"worker_id":row[2],"state":row[8],
            "fencing_token":row[9],"issued_at":row[10],"expires_at":row[11],"resource_keys":resources,
            "request_sha256":row[14],"worker_contacted":False,"task_dispatched":False,
            "code_executed":False,"merge_or_release":False}

SELECT_LEASE = """SELECT lease_id,task_id,worker_id,worker_fingerprint_sha256,source_commit,target,
 task_envelope_sha256,authorization_policy_sha256,state,fencing_token,issued_at,expires_at,ttl_seconds,
 idempotency_key,request_sha256,resource_keys_json FROM task_leases"""

def acquire_lease(db, request, auth, rbac, worker_record, now=None):
    _validate_request(request)
    current=now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        raise LeaseError("clock must be timezone-aware")
    current=current.astimezone(timezone.utc)
    _validate_gates(request,auth,rbac,worker_record,current)
    digest=hashlib.sha256(_canonical(request)).hexdigest()
    _expire_due_atomic(db,current)
    db.execute("BEGIN IMMEDIATE")
    try:
        existing=db.execute(SELECT_LEASE+" WHERE idempotency_key=?",(request["idempotency_key"],)).fetchone()
        if existing:
            if existing[14] != digest:
                raise LeaseError("idempotency key was already used for a different request")
            if existing[8] not in ACTIVE:
                raise LeaseError("idempotent lease exists but is no longer active")
            db.commit()
            return _result(existing)
        active=db.execute("SELECT COUNT(*) FROM task_leases WHERE worker_id=? AND state IN ('OFFERED','ACCEPTED','ACTIVE')",(request["worker_id"],)).fetchone()[0]
        trusted_limit=worker_record["max_concurrent_leases"]
        effective_limit=min(request["max_concurrent_leases"],trusted_limit)
        if active >= effective_limit:
            raise LeaseError("worker concurrency limit reached")
        conflicts=db.execute("SELECT resource_key FROM lease_resource_locks WHERE resource_key IN ("+
                             ",".join("?" for _ in request["resource_keys"])+")",request["resource_keys"]).fetchall()
        if conflicts:
            raise LeaseError("exclusive resource conflict: "+", ".join(x[0] for x in conflicts))
        counter=db.execute("SELECT value FROM lease_meta WHERE key='fencing_counter'").fetchone()[0]+1
        db.execute("UPDATE lease_meta SET value=? WHERE key='fencing_counter'",(counter,))
        lease_id=str(uuid.uuid4())
        issued=current.isoformat()
        expires=(current+timedelta(seconds=request["ttl_seconds"])).isoformat()
        db.execute("""INSERT INTO task_leases
          (lease_id,task_id,worker_id,worker_fingerprint_sha256,source_commit,target,task_envelope_sha256,
           authorization_policy_sha256,state,fencing_token,issued_at,expires_at,ttl_seconds,idempotency_key,
           request_sha256,resource_keys_json)
          VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
          (lease_id,request["task_id"],request["worker_id"],request["worker_fingerprint_sha256"],
           request["source_commit"],request["target"],request["task_envelope_sha256"],
           request["authorization_policy_sha256"],"ACTIVE",counter,issued,expires,request["ttl_seconds"],
           request["idempotency_key"],digest,json.dumps(request["resource_keys"],separators=(",",":"))))
        db.executemany("INSERT INTO lease_resource_locks(resource_key,lease_id) VALUES(?,?)",
                       [(key,lease_id) for key in request["resource_keys"]])
        row=db.execute(SELECT_LEASE+" WHERE lease_id=?",(lease_id,)).fetchone()
        db.commit()
        return _result(row)
    except Exception:
        if db.in_transaction:
            db.rollback()
        raise

def renew_lease(db, lease_id, worker_id, fencing_token, ttl_seconds, now=None):
    current=now or datetime.now(timezone.utc)
    if current.tzinfo is None or type(ttl_seconds) is not int or not 15<=ttl_seconds<=3600:
        raise LeaseError("renewal clock or TTL is invalid")
    current=current.astimezone(timezone.utc)
    _expire_due_atomic(db,current)
    db.execute("BEGIN IMMEDIATE")
    try:
        row=db.execute(SELECT_LEASE+" WHERE lease_id=?",(lease_id,)).fetchone()
        if row is None or row[8]!="ACTIVE" or row[2]!=worker_id or row[9]!=fencing_token:
            raise LeaseError("lease is missing, inactive, expired or fenced by a newer token")
        expires_dt=current+timedelta(seconds=ttl_seconds)
        if expires_dt <= _time(row[11], "lease.expires_at"):
            raise LeaseError("renewal must extend the current lease expiry")
        expires=expires_dt.isoformat()
        db.execute("UPDATE task_leases SET expires_at=?,ttl_seconds=? WHERE lease_id=?",(expires,ttl_seconds,lease_id))
        updated=db.execute(SELECT_LEASE+" WHERE lease_id=?",(lease_id,)).fetchone()
        db.commit()
        return _result(updated)
    except Exception:
        if db.in_transaction:
            db.rollback()
        raise

def transition_lease(db, lease_id, new_state, worker_id=None, fencing_token=None, now=None):
    if new_state not in {"COMPLETED","REVOKED","FAILED"}:
        raise LeaseError("only COMPLETED, REVOKED or FAILED are valid terminal transitions")
    current=now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        raise LeaseError("clock must be timezone-aware")
    current=current.astimezone(timezone.utc)
    _expire_due_atomic(db,current)
    db.execute("BEGIN IMMEDIATE")
    try:
        row=db.execute(SELECT_LEASE+" WHERE lease_id=?",(lease_id,)).fetchone()
        if row is None or row[8] not in ACTIVE:
            raise LeaseError("lease is missing or not active")
        if new_state=="COMPLETED" and (row[2]!=worker_id or row[9]!=fencing_token):
            raise LeaseError("completion requires the current worker and fencing token")
        db.execute("UPDATE task_leases SET state=? WHERE lease_id=?",(new_state,lease_id))
        _release_locks(db,lease_id)
        updated=db.execute(SELECT_LEASE+" WHERE lease_id=?",(lease_id,)).fetchone()
        db.commit()
        return _result(updated)
    except Exception:
        if db.in_transaction:
            db.rollback()
        raise

def _connect(path):
    path=Path(path)
    path.parent.mkdir(parents=True,exist_ok=True)
    db=sqlite3.connect(str(path),timeout=15,isolation_level=None)
    initialize_store(db)
    return db

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db",type=Path,required=True,help="local SQLite lease ledger")
    parser.add_argument("--init",action="store_true",help="initialize the local ledger only")
    args=parser.parse_args(argv)
    db=None
    try:
        db=_connect(args.db)
        print(json.dumps({"initialized":True,"backend":"local-sqlite","execution_started":False},indent=2))
        return 0
    except (OSError,sqlite3.Error,LeaseError) as exc:
        print("LEASE_MANAGER_BLOCKED: "+str(exc),file=sys.stderr)
        return 2
    finally:
        if db is not None: db.close()

if __name__=="__main__":
    raise SystemExit(main())
