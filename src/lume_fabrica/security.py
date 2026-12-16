from __future__ import annotations

import hashlib
import re
from pathlib import Path

PROTECTED_BRANCHES = {"main", "PLAY"}
DESTRUCTIVE_PATTERNS = (
    r"\brm\s+-rf\b",
    r"\bgit\s+push\b.*--force",
    r"\bgit\s+reset\s+--hard\b",
    r"\bDROP\s+TABLE\b",
)
SECRET_PATTERNS = (
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")),
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("generic-secret-assignment", re.compile(r"(?i)\b(?:api[_-]?key|secret|password|token)\s*[:=]\s*['\"][^'\"]{8,}['\"]")),
)


class PolicyError(RuntimeError):
    pass


def assert_branch_writable(branch: str, *, approved: bool = False) -> None:
    if branch in PROTECTED_BRANCHES and not approved:
        raise PolicyError(f"Branch protegida '{branch}' exige autorização expressa.")


def assert_command_safe(command: str, *, approved: bool = False) -> None:
    if approved:
        return
    for pattern in DESTRUCTIVE_PATTERNS:
        if re.search(pattern, command, flags=re.IGNORECASE):
            raise PolicyError(f"Comando destrutivo bloqueado: {command}")


def scan_text_for_secrets(text: str) -> list[str]:
    return [name for name, pattern in SECRET_PATTERNS if pattern.search(text)]


def scan_path_for_secrets(root: Path, *, max_files: int = 2000) -> list[dict]:
    findings: list[dict] = []
    ignored = {".git", ".gradle", "build", "node_modules", "__pycache__"}
    count = 0
    for path in sorted(root.rglob("*")):
        if any(part in ignored for part in path.parts) or not path.is_file():
            continue
        count += 1
        if count > max_files:
            break
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for kind in scan_text_for_secrets(text):
            findings.append({"path": str(path.relative_to(root)), "kind": kind})
    return findings


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()
