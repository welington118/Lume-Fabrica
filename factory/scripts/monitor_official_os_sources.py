#!/usr/bin/env python3
"""Check official vendor documentation pages for availability/content changes.

This monitor does not scrape arbitrary HTML into version claims. It emits a
review report; a human must inspect changes and approve catalog updates.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

MAX_BYTES = 2_000_000
USER_AGENT = "LumeFactory-OfficialSourceMonitor/1.0"


def check_source(source: dict, timeout: float = 15.0) -> dict:
    request = urllib.request.Request(
        source["url"], headers={"User-Agent": USER_AGENT, "Accept": "text/html,application/json"}
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read(MAX_BYTES + 1)
            if len(body) > MAX_BYTES:
                return {"id": source["id"], "status": "BLOCKED_TOO_LARGE", "http_status": response.status}
            return {
                "id": source["id"], "status": "AVAILABLE", "http_status": response.status,
                "final_url": response.geturl(),
                "sha256": hashlib.sha256(body).hexdigest(),
                "bytes": len(body), "content_type": response.headers.get("Content-Type", ""),
            }
    except urllib.error.HTTPError as exc:
        return {"id": source["id"], "status": "HTTP_ERROR", "http_status": exc.code}
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {"id": source["id"], "status": "UNREACHABLE", "error_type": type(exc).__name__}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sources", type=Path, default=Path("factory/catalog/official-os-sources.json"))
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.timeout <= 0 or args.timeout > 60:
        parser.error("--timeout must be between 0 and 60 seconds")
    try:
        registry = json.loads(args.sources.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    results = [check_source(source, args.timeout) for source in registry.get("sources", [])]
    report = {
        "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "policy": "Source availability/hash change is a review signal, not automatic approval or version extraction.",
        "results": results,
    }
    rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    return 0 if all(row["status"] == "AVAILABLE" for row in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
