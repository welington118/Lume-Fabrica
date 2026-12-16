#!/usr/bin/env python3
"""Fail-closed offline RBAC decision engine. It authorizes no execution itself."""
from __future__ import annotations
import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROLES={"observer","worker","builder","test-operator","security-reviewer","release-manager","policy-admin"}
ALWAYS_DENIED={"MERGE","RELEASE","PUBLISH","SIGN_PRODUCTION","MANAGE_SECRETS","CHANGE_RUNNER_PERMISSIONS","DELETE_PROTECTED_BRANCH","DISABLE_AUDIT"}

class PolicyError(ValueError):
    pass

def _parse_time(value, label):
    if not isinstance(value,str):
        raise PolicyError(label+" must be timezone-aware ISO-8601")
    try:
        parsed=datetime.fromisoformat(value.replace("Z","+00:00"))
    except ValueError as exc:
        raise PolicyError(label+" must be timezone-aware ISO-8601") from exc
    if parsed.tzinfo is None:
        raise PolicyError(label+" must include timezone")
    return parsed.astimezone(timezone.utc)

def validate_policy(policy):
    if not isinstance(policy,dict) or set(policy)!={"schema_version","policy_id","principals","permissions","explicit_denials"}:
        raise PolicyError("policy fields do not match strict schema")
    if policy["schema_version"]!=1 or not isinstance(policy["policy_id"],str) or not policy["policy_id"]:
        raise PolicyError("unsupported schema or missing policy_id")
    if not isinstance(policy["principals"],list) or not isinstance(policy["permissions"],list) or not isinstance(policy["explicit_denials"],list):
        raise PolicyError("principals, permissions and explicit_denials must be arrays")
    ids=set()
    for principal in policy["principals"]:
        if not isinstance(principal,dict) or set(principal)!={"principal_id","role","status","not_before","not_after","scopes"}:
            raise PolicyError("invalid principal record")
        pid=principal["principal_id"]
        if not isinstance(pid,str) or not pid or pid in ids:
            raise PolicyError("principal_id must be unique and non-empty")
        ids.add(pid)
        if principal["role"] not in ROLES or principal["status"] not in {"ACTIVE","SUSPENDED","REVOKED"}:
            raise PolicyError("invalid role or principal status")
        if not isinstance(principal["scopes"],list) or any(not isinstance(s,str) or not s for s in principal["scopes"]):
            raise PolicyError("invalid principal scopes")
        if len(set(principal["scopes"]))!=len(principal["scopes"]):
            raise PolicyError("duplicate principal scopes")
        if _parse_time(principal["not_before"],"not_before")>=_parse_time(principal["not_after"],"not_after"):
            raise PolicyError("principal validity interval is empty")
    seen=set()
    for item in policy["permissions"]:
        if not isinstance(item,dict) or set(item)!={"role","action","resource_prefix"}:
            raise PolicyError("invalid permission record")
        if item["role"] not in ROLES or not isinstance(item["action"],str) or not item["action"].isupper() or not isinstance(item["resource_prefix"],str) or not item["resource_prefix"]:
            raise PolicyError("invalid permission role/action/resource")
        key=(item["role"],item["action"],item["resource_prefix"])
        if key in seen:
            raise PolicyError("duplicate permission")
        seen.add(key)
    if any(not isinstance(a,str) or not a.isupper() for a in policy["explicit_denials"]):
        raise PolicyError("explicit_denials must contain uppercase action identifiers")
    return True

def authorize_action(policy, principal_id, action, resource, now=None, author_id=None):
    validate_policy(policy)
    current=now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        raise PolicyError("authorization clock must be timezone-aware")
    current=current.astimezone(timezone.utc)
    policy_digest=hashlib.sha256(json.dumps(policy,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()).hexdigest()
    def deny(reason):
        return {"decision":"DENY","reason":reason,"principal_id":principal_id,"action":action,
                "resource":resource,"policy_id":policy["policy_id"],"policy_sha256":policy_digest,
                "execution_started":False,"worker_contacted":False,"source_modified":False,
                "merge_or_release":False}
    if not isinstance(action,str) or not action or not isinstance(resource,str) or not resource:
        raise PolicyError("action and resource are required")
    if action in ALWAYS_DENIED or action in policy["explicit_denials"]:
        return deny("action is explicitly prohibited by the safety boundary")
    matches=[p for p in policy["principals"] if p["principal_id"]==principal_id]
    if len(matches)!=1:
        return deny("principal is missing or duplicated")
    principal=matches[0]
    if principal["status"]!="ACTIVE":
        return deny("principal is suspended or revoked")
    if not (_parse_time(principal["not_before"],"not_before")<=current<_parse_time(principal["not_after"],"not_after")):
        return deny("principal is outside its validity window")
    if author_id is not None and author_id==principal_id and action in {"APPROVE_PATCH","INDEPENDENT_REVIEW","APPROVE_SECURITY_EXCEPTION"}:
        return deny("self-approval and self-review are prohibited")
    if not any(resource==scope or resource.startswith(scope.rstrip("/")+"/") for scope in principal["scopes"]):
        return deny("resource is outside principal scope")
    permitted=any(x["role"]==principal["role"] and x["action"]==action and
                  (resource==x["resource_prefix"] or resource.startswith(x["resource_prefix"].rstrip("/")+"/"))
                  for x in policy["permissions"])
    if not permitted:
        return deny("no matching role permission; default deny")
    return {"decision":"ALLOW","reason":"active principal, valid scope and explicit role permission matched",
            "principal_id":principal_id,"role":principal["role"],"action":action,"resource":resource,
            "policy_id":policy["policy_id"],"policy_sha256":policy_digest,
            "execution_started":False,"worker_contacted":False,"source_modified":False,
            "merge_or_release":False,
            "warning":"This is an offline policy decision only; it does not authenticate the caller, sign the decision, contact workers or execute the action."}

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy",type=Path,required=True)
    parser.add_argument("--principal",required=True)
    parser.add_argument("--action",required=True)
    parser.add_argument("--resource",required=True)
    parser.add_argument("--author")
    args=parser.parse_args(argv)
    try:
        policy=json.loads(args.policy.read_text(encoding="utf-8"))
        result=authorize_action(policy,args.principal,args.action,args.resource,author_id=args.author)
    except (OSError,json.JSONDecodeError,PolicyError) as exc:
        print("AUTHORIZATION_BLOCKED: "+str(exc),file=sys.stderr)
        return 2
    print(json.dumps(result,indent=2,ensure_ascii=False))
    return 0 if result["decision"]=="ALLOW" else 3

if __name__=="__main__":
    raise SystemExit(main())
