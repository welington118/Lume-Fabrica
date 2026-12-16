#!/usr/bin/env python3
"""Run the Lume Factory's fixed, bounded GitHub quality cycle.

This controller executes only repository-owned validation commands. It does not
modify source files, contact workers, use secrets, publish packages, or merge PRs.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REPORT_DIR = Path(os.environ.get("LUME_EVIDENCE_DIR", ROOT / "factory-evidence")).resolve()

CHECKS = [
    ("python_syntax", [sys.executable, "-m", "compileall", "-q", "factory"]),
    ("unit_tests", [sys.executable, "-m", "unittest", "discover", "-s", "factory/tests", "-p", "test_*.py", "-v"]),
    ("os_version_catalog", [sys.executable, "factory/scripts/validate_os_catalog.py"]),
    ("unified_project_manifest", [sys.executable, "factory/scripts/validate_unified_project.py"]),
    ("autonomous_policy", [sys.executable, "factory/scripts/validate_autonomous_policy.py"]),
    ("skill_registry", [sys.executable, "factory/scripts/validate_skill_registry.py"]),
    ("cooperative_workflow_plan", [sys.executable, "-m", "factory.scripts.plan_cooperative_workflow", "--workflow", "factory/orchestration/cooperative-workflow.example.json"]),
    ("worker_preflight", [sys.executable, "-m", "factory.scripts.worker_preflight_inventory"]),
    ("lease_manager_cli", [sys.executable, "-m", "factory.scripts.task_lease_manager", "--help"]),
    ("control_plane_auth_cli", [sys.executable, "-m", "factory.scripts.authenticate_control_plane_message", "--help"]),
]

def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()

def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()

def validate_json_tree() -> tuple[bool, str]:
    files = sorted((ROOT / "factory").rglob("*.json"))
    failures = []
    for path in files:
        try:
            json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            failures.append(f"{path.relative_to(ROOT)}: {exc}")
    if failures:
        return False, "\n".join(failures)
    return True, f"Validated {len(files)} JSON files."

def main() -> int:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    logs_dir = REPORT_DIR / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    started = utc_now()
    results = []

    for name, command in CHECKS:
        log_path = logs_dir / f"{name}.log"
        before = time.monotonic()
        try:
            completed = subprocess.run(
                command, cwd=ROOT, text=True, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, timeout=1200, check=False,
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            )
            output = completed.stdout or ""
            code = completed.returncode
            status = "PASSED" if code == 0 else "FAILED"
        except subprocess.TimeoutExpired as exc:
            captured = exc.stdout or ""
            if isinstance(captured, bytes):
                captured = captured.decode("utf-8", errors="replace")
            output = captured + "\nTIMEOUT after 1200 seconds\n"
            code = 124
            status = "FAILED"
        except OSError as exc:
            output = f"Unable to start check: {exc}\n"
            code = 127
            status = "FAILED"
        log_path.write_text(output, encoding="utf-8")
        results.append({
            "name": name, "status": status, "exit_code": code,
            "duration_seconds": round(time.monotonic() - before, 3),
            "log": str(log_path.relative_to(REPORT_DIR)),
        })

    json_ok, json_message = validate_json_tree()
    json_log = logs_dir / "json_tree.log"
    json_log.write_text(json_message + "\n", encoding="utf-8")
    results.append({
        "name": "json_tree", "status": "PASSED" if json_ok else "FAILED",
        "exit_code": 0 if json_ok else 1, "duration_seconds": 0,
        "log": str(json_log.relative_to(REPORT_DIR)),
    })

    finished = utc_now()
    overall = "PASSED" if all(item["status"] == "PASSED" for item in results) else "FAILED"
    report = {
        "schema_version": 1,
        "factory": "Lume",
        "cycle": "github-native-quality-cycle",
        "status": overall,
        "started_at": started,
        "finished_at": finished,
        "repository": os.environ.get("GITHUB_REPOSITORY", "local"),
        "ref": os.environ.get("GITHUB_REF", "local"),
        "commit": os.environ.get("GITHUB_SHA", "unknown"),
        "run_id": os.environ.get("GITHUB_RUN_ID", "local"),
        "checks": results,
        "safety": {
            "source_modified": False,
            "workers_contacted": False,
            "secrets_read": False,
            "merge_or_release": False,
            "production_signing_or_publish": False,
        },
    }
    report_path = REPORT_DIR / "quality-cycle-report.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    summary = [
        "# Lume Factory — GitHub quality cycle", "",
        f"- **Result:** {overall}",
        f"- **Repository:** {report['repository']}",
        f"- **Ref:** {report['ref']}",
        f"- **Commit:** {report['commit']}",
        f"- **Run:** {report['run_id']}",
        f"- **Started:** {started}",
        f"- **Finished:** {finished}", "",
        "| Check | Result | Exit | Duration (s) |",
        "|---|---:|---:|---:|",
    ]
    summary.extend(
        f"| {item['name']} | {item['status']} | {item['exit_code']} | {item['duration_seconds']} |"
        for item in results
    )
    summary.extend(["", "## Safety boundaries", "",
        "This cycle performs repository-owned validation only. It does not dispatch workers, modify source, read secrets, sign, publish, or merge.", "",
        "A successful controller cycle does not prove platform runtime compatibility or replace device/emulator testing.", ""])
    (REPORT_DIR / "summary.md").write_text("\n".join(summary), encoding="utf-8")

    manifest_files = sorted(path for path in REPORT_DIR.rglob("*") if path.is_file()
                            and path.name != "sha256-manifest.json")
    manifest = {
        "schema_version": 1,
        "algorithm": "SHA-256",
        "files": [
            {"path": str(path.relative_to(REPORT_DIR)), "size_bytes": path.stat().st_size,
             "sha256": sha256_file(path)}
            for path in manifest_files
        ],
    }
    (REPORT_DIR / "sha256-manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    print((REPORT_DIR / "summary.md").read_text(encoding="utf-8"))
    return 0 if overall == "PASSED" else 1

if __name__ == "__main__":
    raise SystemExit(main())
