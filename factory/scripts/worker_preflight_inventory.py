#!/usr/bin/env python3
"""Read-only, local worker inventory. Does not execute tools or contact a network."""
from __future__ import annotations
import argparse
import json
import os
import platform
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

TOOLS = (
    "git", "python3", "python", "java", "gradle", "adb", "docker", "podman",
    "cmake", "ninja", "dotnet", "xcodebuild", "clang", "node", "npm",
    "flutter", "rustc", "cargo", "pytest", "maestro"
)
SDK_PATHS = {
    "android_sdk": ("ANDROID_HOME", "ANDROID_SDK_ROOT"),
    "java_home": ("JAVA_HOME",),
    "flutter_sdk": ("FLUTTER_ROOT",),
}

def _memory_bytes():
    # Read a standard local kernel information file only; no subprocesses.
    meminfo = Path("/proc/meminfo")
    if meminfo.is_file():
        for line in meminfo.read_text(encoding="ascii", errors="ignore").splitlines():
            if line.startswith("MemTotal:"):
                try:
                    return int(line.split()[1]) * 1024
                except (ValueError, IndexError):
                    return None
    return None

def collect_inventory():
    tools = {}
    for name in TOOLS:
        path = shutil.which(name)
        tools[name] = {"available": path is not None}
    sdk_paths = {}
    for sdk, variables in SDK_PATHS.items():
        # Report presence only; never expose environment values or filesystem paths.
        sdk_paths[sdk] = any(bool(os.environ.get(key)) for key in variables)
    return {
        "schema_version": 1,
        "inventory_type": "LOCAL_READ_ONLY_PREFLIGHT",
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "host": {
            "system": platform.system().lower(),
            "release": platform.release(),
            "machine": platform.machine(),
            "python": platform.python_version(),
            "logical_cpu_count": os.cpu_count(),
            "memory_bytes": _memory_bytes(),
        },
        "tools": tools,
        "sdk_environment_presence": sdk_paths,
        "network_contacted": False,
        "commands_executed": False,
        "secrets_collected": False,
        "worker_identity": None,
        "limitations": [
            "Tool presence is not a version or functional compatibility proof.",
            "SDK environment presence does not prove SDK validity or licensing.",
            "No device, emulator, runner isolation, capacity load or network reachability was tested.",
            "This inventory is not an authenticated worker registration."
        ]
    }

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = collect_inventory()
    rendered = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
