#!/usr/bin/env python3
"""Offline validation for Lume task envelopes and artifact handoffs; never executes tasks."""
from __future__ import annotations
import argparse, json, re, sys, uuid
from datetime import datetime
from pathlib import Path, PurePosixPath

TASK_TYPES={"SPECIFY","GENERATE","STATIC_CHECKS","UNIT_TESTS","BUILD","DEVICE_TESTS","SECURITY_REVIEW","PACKAGE"}
VERSION_TRACKS={"current_stable","previous_supported","legacy_still_deployed","preview_opt_in"}
FORBIDDEN_KEYS={"command","commands","shell","script","env","environment","secret","secrets","token","credential","credentials","private_key","docker_socket","host_path"}
SHA40=re.compile(r"^[a-f0-9]{40}$")
SHA64=re.compile(r"^[a-f0-9]{64}$")
PROJECT_ID=re.compile(r"^[a-z][a-z0-9-]{1,47}$")
NONCE=re.compile(r"^[A-Za-z0-9_-]{16,128}$")
WORKER_ID=re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

class ContractError(ValueError): pass

def _object(value,label):
    if not isinstance(value,dict): raise ContractError(f"{label} must be an object")
    return value

def _keys(obj,required,allowed,label):
    missing=set(required)-set(obj); extra=set(obj)-set(allowed)
    if missing: raise ContractError(f"{label} missing fields: {', '.join(sorted(missing))}")
    if extra: raise ContractError(f"{label} contains unsupported fields: {', '.join(sorted(extra))}")

def _scan_forbidden(value,path="$"):
    if isinstance(value,dict):
        for key,child in value.items():
            if str(key).lower() in FORBIDDEN_KEYS: raise ContractError(f"forbidden field at {path}.{key}")
            _scan_forbidden(child,f"{path}.{key}")
    elif isinstance(value,list):
        for i,child in enumerate(value): _scan_forbidden(child,f"{path}[{i}]")

def _uuid(value,label):
    try: parsed=uuid.UUID(value)
    except (ValueError,TypeError,AttributeError) as exc: raise ContractError(f"{label} must be a canonical UUID") from exc
    if str(parsed)!=value: raise ContractError(f"{label} must be a canonical UUID")

def _timestamp(value,label):
    if not isinstance(value,str): raise ContractError(f"{label} must be an ISO-8601 timestamp")
    try: parsed=datetime.fromisoformat(value.replace("Z","+00:00"))
    except ValueError as exc: raise ContractError(f"{label} must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None: raise ContractError(f"{label} must include a timezone")
    return parsed

def validate_task_envelope(data):
    obj=_object(data,"task envelope")
    required={"schema_version","task_id","project_id","task_type","source_commit","target","issued_at","expires_at","nonce","authorization_ref","limits","policy"}
    _keys(obj,required,required,"task envelope"); _scan_forbidden(obj)
    if obj["schema_version"]!=1: raise ContractError("unsupported task envelope schema_version")
    _uuid(obj["task_id"],"task_id")
    if not isinstance(obj["project_id"],str) or not PROJECT_ID.fullmatch(obj["project_id"]): raise ContractError("invalid project_id")
    if not isinstance(obj["task_type"],str) or obj["task_type"] not in TASK_TYPES: raise ContractError("unsupported task_type")
    if not isinstance(obj["source_commit"],str) or not SHA40.fullmatch(obj["source_commit"]): raise ContractError("source_commit must be a full Git SHA")
    target=_object(obj["target"],"target"); _keys(target,{"platform","version_track"},{"platform","version_track"},"target")
    if not isinstance(target["platform"],str) or not 1<=len(target["platform"])<=64: raise ContractError("invalid target.platform")
    if not isinstance(target["version_track"],str) or target["version_track"] not in VERSION_TRACKS: raise ContractError("invalid target.version_track")
    issued=_timestamp(obj["issued_at"],"issued_at"); expires=_timestamp(obj["expires_at"],"expires_at")
    if expires<=issued: raise ContractError("expires_at must be later than issued_at")
    if not isinstance(obj["nonce"],str) or not NONCE.fullmatch(obj["nonce"]): raise ContractError("invalid nonce")
    if not isinstance(obj["authorization_ref"],str) or not 8<=len(obj["authorization_ref"])<=256: raise ContractError("invalid authorization_ref")
    limits=_object(obj["limits"],"limits"); _keys(limits,{"runtime_seconds","output_bytes","max_attempts"},{"runtime_seconds","output_bytes","max_attempts"},"limits")
    for key,(low,high) in {"runtime_seconds":(1,14400),"output_bytes":(1,1073741824),"max_attempts":(1,3)}.items():
        if type(limits[key]) is not int or not low<=limits[key]<=high: raise ContractError(f"limits.{key} must be between {low} and {high}")
    policy=_object(obj["policy"],"policy"); policy_keys={"network","privileged_execution","host_mounts","production_secrets","signing","release","auto_merge"}
    _keys(policy,policy_keys,policy_keys,"policy")
    if not isinstance(policy["network"],str) or policy["network"] not in {"DENY","ALLOWLIST_ONLY"}: raise ContractError("network policy must be DENY or ALLOWLIST_ONLY")
    for key in policy_keys-{"network"}:
        if policy[key] is not False: raise ContractError(f"policy.{key} must be false")
    return {"valid":True,"contract":"TASK_ENVELOPE_V1","execution_started":False}

def validate_artifact_handoff(data):
    obj=_object(data,"artifact handoff")
    required={"schema_version","handoff_id","task_id","worker_id","source_commit","outcome","verification_status","created_at","artifacts","evidence"}
    _keys(obj,required,required,"artifact handoff"); _scan_forbidden(obj)
    if obj["schema_version"]!=1: raise ContractError("unsupported handoff schema_version")
    _uuid(obj["handoff_id"],"handoff_id"); _uuid(obj["task_id"],"task_id")
    if not isinstance(obj["worker_id"],str) or not WORKER_ID.fullmatch(obj["worker_id"]): raise ContractError("invalid worker_id")
    if not isinstance(obj["source_commit"],str) or not SHA40.fullmatch(obj["source_commit"]): raise ContractError("source_commit must be a full Git SHA")
    if not isinstance(obj["outcome"],str) or obj["outcome"] not in {"SUCCEEDED","FAILED","BLOCKED"}: raise ContractError("invalid outcome")
    if not isinstance(obj["verification_status"],str) or obj["verification_status"]!="PENDING_INDEPENDENT_REVIEW": raise ContractError("handoff cannot self-approve; independent review must remain pending")
    _timestamp(obj["created_at"],"created_at")
    if not isinstance(obj["artifacts"],list): raise ContractError("artifacts must be an array")
    seen=set()
    for i,artifact in enumerate(obj["artifacts"]):
        artifact=_object(artifact,f"artifacts[{i}]"); fields={"logical_path","sha256","size_bytes","media_type"}
        _keys(artifact,fields,fields,f"artifacts[{i}]")
        path=artifact["logical_path"]
        if not isinstance(path,str) or not path or len(path)>512 or chr(92) in path: raise ContractError(f"invalid artifact path at index {i}")
        parsed=PurePosixPath(path)
        if parsed.is_absolute() or any(part in {"",".",".."} for part in path.split("/")): raise ContractError(f"unsafe artifact path at index {i}")
        if path in seen: raise ContractError("duplicate artifact logical_path")
        seen.add(path)
        if not isinstance(artifact["sha256"],str) or not SHA64.fullmatch(artifact["sha256"]): raise ContractError(f"invalid SHA-256 at artifacts[{i}]")
        if type(artifact["size_bytes"]) is not int or not 0<=artifact["size_bytes"]<=1073741824: raise ContractError(f"invalid size_bytes at artifacts[{i}]")
        if not isinstance(artifact["media_type"],str) or not 1<=len(artifact["media_type"])<=128: raise ContractError(f"invalid media_type at artifacts[{i}]")
    if not isinstance(obj["evidence"],list) or any(not isinstance(x,str) or not x or len(x)>512 for x in obj["evidence"]): raise ContractError("evidence must contain non-empty references of at most 512 characters")
    return {"valid":True,"contract":"ARTIFACT_HANDOFF_V1","verification_status":"PENDING_INDEPENDENT_REVIEW","artifacts_count":len(obj["artifacts"])}

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument("kind",choices=["task","handoff"]); parser.add_argument("input",type=Path); args=parser.parse_args(argv)
    try:
        data=json.loads(args.input.read_text(encoding="utf-8"))
        result=validate_task_envelope(data) if args.kind=="task" else validate_artifact_handoff(data)
    except (OSError,json.JSONDecodeError,ContractError) as exc:
        print(f"INVALID: {exc}",file=sys.stderr); return 2
    print(json.dumps(result,indent=2)+"\n",end=""); return 0

if __name__=="__main__": raise SystemExit(main())
