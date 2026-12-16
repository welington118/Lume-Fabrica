#!/usr/bin/env python3
"""Offline structural validator for the Lume OS/SDK version catalog."""
from __future__ import annotations
import argparse
import json
import re
import sys
from pathlib import Path

ALLOWED_CHANNELS = {"stable", "preview", "legacy"}
ALLOWED_STATUSES = {
    "DISCOVERED_NOT_BUILD_TESTED", "BUILD_AND_RUNTIME_TESTED", "BUILD_TESTED",
    "STATIC_ONLY", "COMPANION_OR_WEB_ONLY", "UNSUPPORTED",
    "BLOCKED_NO_SDK", "BLOCKED_NO_DEVICE",
}
ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,95}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def validate(catalog: dict, sources: dict) -> list[str]:
    errors: list[str] = []
    if catalog.get("schema_version") != 1:
        errors.append("catalog schema_version must be 1")
    if not DATE_RE.fullmatch(str(catalog.get("catalog_date", ""))):
        errors.append("catalog_date must use YYYY-MM-DD")
    source_ids = {s.get("id") for s in sources.get("sources", []) if isinstance(s, dict)}
    seen: set[str] = set()
    records = catalog.get("records")
    if not isinstance(records, list) or not records:
        return errors + ["records must be a non-empty list"]
    for index, item in enumerate(records):
        prefix = f"records[{index}]"
        if not isinstance(item, dict):
            errors.append(f"{prefix} must be an object")
            continue
        rid = item.get("id")
        if not isinstance(rid, str) or not ID_RE.fullmatch(rid):
            errors.append(f"{prefix}.id invalid")
        elif rid in seen:
            errors.append(f"duplicate record id: {rid}")
        else:
            seen.add(rid)
        for field in ("platform", "kind", "version", "source_id", "notes"):
            if not isinstance(item.get(field), str) or not item[field].strip():
                errors.append(f"{prefix}.{field} required")
        if item.get("channel") not in ALLOWED_CHANNELS:
            errors.append(f"{prefix}.channel invalid")
        if item.get("status") not in ALLOWED_STATUSES:
            errors.append(f"{prefix}.status invalid")
        if item.get("source_id") not in source_ids:
            errors.append(f"{prefix}.source_id does not exist")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--catalog", type=Path, default=Path("factory/catalog/os-version-catalog.json"))
    parser.add_argument("--sources", type=Path, default=Path("factory/catalog/official-os-sources.json"))
    args = parser.parse_args()
    try:
        catalog = json.loads(args.catalog.read_text(encoding="utf-8"))
        sources = json.loads(args.sources.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    errors = validate(catalog, sources)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(f"OK: {len(catalog['records'])} version/toolchain records; {len(sources.get('sources', []))} official sources.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
