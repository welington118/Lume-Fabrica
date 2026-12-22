"""Evidência de workspace isolado do executor (só stdlib, sem rede).

Fecha a maior lacuna confirmada do contrato de executores: ``files_changed``
só era conhecido com provider injetado (ex.: ``git status`` futuro).  Este
módulo produz essa evidência sem executar comando algum:

* ``snapshot_workspace`` — hashes SHA-256 antes/depois, com regras de
  ignore (VCS/cache/build), tetos de quantidade/tamanho/profundidade e
  redação de segredos nos caminhos do relatório;
* ``diff_snapshots`` — criados/modificados/removidos/não verificados;
* ``prepare_isolated_copy`` / ``IsolatedWorkspace`` — cópia temporária de
  trabalho verificada por hash, sem symlink, sem arquivo sensível
  (``.env``, chaves, credenciais nunca são lidos nem copiados) e sem
  tocar a origem;
* ``changed_files_provider`` / ``apply_workspace_diff`` — integração com
  ``ExecutionEvidence`` existente.

Limites honestos: isto NÃO é autonomia real nem compilação Android, não
executa executor/comando e não isola rede/processo — é só a evidência de
arquivos e a cópia de trabalho sobre a qual um executor futuro, aprovado
e com custo controlado, poderia operar.  Arquivo acima do teto, sensível
ou ilegível entra como *não verificado*, nunca como "inalterado".
"""
from __future__ import annotations

import fnmatch
import hashlib
import os
import stat
import tempfile
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Callable

from .security import SENSITIVE_FILENAMES, SENSITIVE_SUFFIXES, redact_text

# Ignorados por segmento relativo (mesma precedência da análise de projeto:
# projeto sob pasta build/ não some; build/ dentro do projeto é saída).
DEFAULT_IGNORE_DIRS = frozenset({
    ".git", ".hg", ".svn", ".gradle", ".cxx", "build", "node_modules",
    "__pycache__", ".pytest_cache", ".mypy_cache", ".lume-fabrica",
    ".idea",
})
DEFAULT_IGNORE_FILE_PATTERNS = ("*.pyc", "*.pyo", "*.class", ".DS_Store")
_MAX_REPORT_ITEMS = 1000
_CHUNK = 1024 * 1024


def _is_sensitive_name(name: str) -> bool:
    lowered = name.casefold()
    if lowered in SENSITIVE_FILENAMES or lowered.endswith(SENSITIVE_SUFFIXES):
        return True
    if lowered == ".env" or (lowered.startswith(".env.")
                             and not lowered.endswith(".example")):
        return True
    return lowered.startswith("service-account") and lowered.endswith(".json")


def _check_int(name: str, value, low: int, high: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) \
            or not low <= value <= high:
        raise ValueError(f"{name} deve ser inteiro entre {low} e {high}")


@dataclass(frozen=True)
class WorkspaceLimits:
    """Tetos explícitos: estourar vira truncado/não verificado, não silêncio."""

    max_files: int = 10_000
    max_file_bytes: int = 16 * 1024 * 1024
    max_total_bytes: int = 256 * 1024 * 1024
    max_depth: int = 32
    extra_ignore_dirs: tuple[str, ...] = ()
    extra_ignore_patterns: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _check_int("max_files", self.max_files, 1, 100_000)
        _check_int("max_file_bytes", self.max_file_bytes, 1, 1024 ** 3)
        _check_int("max_total_bytes", self.max_total_bytes, 1, 4 * 1024 ** 3)
        _check_int("max_depth", self.max_depth, 1, 128)
        for label, values in (("extra_ignore_dirs", self.extra_ignore_dirs),
                              ("extra_ignore_patterns",
                               self.extra_ignore_patterns)):
            if not isinstance(values, tuple) or any(
                    not isinstance(v, str) or not v.strip()
                    or "/" in v or "\\" in v or v in (".", "..")
                    for v in values):
                raise ValueError(f"{label} deve ser tupla de nomes/padrões "
                                 "sem separador de caminho")

    def to_dict(self) -> dict:
        return {
            "max_files": self.max_files,
            "max_file_bytes": self.max_file_bytes,
            "max_total_bytes": self.max_total_bytes,
            "max_depth": self.max_depth,
            "extra_ignore_dirs": [redact_text(v)
                                  for v in self.extra_ignore_dirs],
            "extra_ignore_patterns": [redact_text(v)
                                      for v in self.extra_ignore_patterns],
        }


@dataclass(frozen=True)
class FileFingerprint:
    path_id: str            # sha256 do caminho relativo cru (chave do diff)
    path: str               # caminho relativo REDIGIDO (relatório)
    kind: str               # file | dir | symlink | other
    size: int
    sha256: str | None      # None = não lido (sensível/teto/erro), não zero
    executable: bool = False
    sensitive: bool = False
    note: str = ""          # sensitive-not-read|oversized|budget|unreadable|unstable
    target_hash: str | None = None   # symlink: hash do alvo, alvo nunca seguido
    # Caminho cru só em memória p/ copiar; fora de repr/relatório.
    relative_path: str = field(default="", repr=False, compare=False)

    def to_dict(self) -> dict:
        return {
            "path": self.path, "kind": self.kind, "size": self.size,
            "sha256": self.sha256, "executable": self.executable,
            "sensitive": self.sensitive, "note": self.note,
            "target_hash": self.target_hash,
        }


@dataclass(frozen=True)
class WorkspaceSnapshot:
    root_name: str          # só o nome da raiz, redigido (não o caminho todo)
    taken_at: str
    entries: tuple[FileFingerprint, ...]
    truncated: bool
    ignored_count: int
    skipped_count: int
    error_count: int
    hashed_bytes: int
    limits: WorkspaceLimits
    root_resolved: str = field(default="", repr=False, compare=False)

    @property
    def complete(self) -> bool:
        return not self.truncated and self.error_count == 0

    def to_dict(self) -> dict:
        shown = self.entries[:_MAX_REPORT_ITEMS]
        return {
            "root_name": self.root_name, "taken_at": self.taken_at,
            "entry_count": len(self.entries),
            "entries": [entry.to_dict() for entry in shown],
            "entries_truncated": len(self.entries) > len(shown),
            "truncated": self.truncated,
            "ignored_count": self.ignored_count,
            "skipped_count": self.skipped_count,
            "error_count": self.error_count,
            "hashed_bytes": self.hashed_bytes,
            "limits": self.limits.to_dict(),
        }


def _path_id(relative: str) -> str:
    return hashlib.sha256(relative.encode("utf-8", "surrogateescape")).hexdigest()


def _hash_file(path: Path, expected: os.stat_result) -> str | None:
    """Hash sem seguir symlink; None se o arquivo mudou durante a leitura."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    digest = hashlib.sha256()
    read = 0
    with os.fdopen(os.open(path, flags), "rb") as handle:
        before = os.fstat(handle.fileno())
        if (before.st_ino, before.st_size, before.st_mtime_ns) != (
                expected.st_ino, expected.st_size, expected.st_mtime_ns):
            return None
        while chunk := handle.read(_CHUNK):
            digest.update(chunk)
            read += len(chunk)
        after = os.fstat(handle.fileno())
    if read != expected.st_size or (after.st_size, after.st_mtime_ns) != (
            expected.st_size, expected.st_mtime_ns):
        return None
    return digest.hexdigest()


def snapshot_workspace(root, limits: WorkspaceLimits | None = None
                       ) -> WorkspaceSnapshot:
    """Snapshot determinístico (ordenado) de hashes de ``root``.

    Não segue symlink (registra alvo por hash), não lê arquivo sensível
    nem especial (FIFO/socket/dispositivo), não executa nada e não usa
    rede.  Raiz symlink/arquivo/inexistente é recusada: workspace isolado
    tem de ser um diretório real nomeado explicitamente.
    """
    limits = limits or WorkspaceLimits()
    if not isinstance(limits, WorkspaceLimits):
        raise ValueError("limits deve ser WorkspaceLimits")
    if not isinstance(root, (str, Path)) or not str(root).strip():
        raise ValueError("root deve ser caminho não vazio")
    root_path = Path(root)
    if root_path.is_symlink() or not root_path.is_dir():
        raise ValueError("root deve ser diretório real (não symlink/arquivo)")
    root_resolved = root_path.resolve()
    ignore_dirs = DEFAULT_IGNORE_DIRS | {
        name.casefold() for name in limits.extra_ignore_dirs}
    ignore_patterns = DEFAULT_IGNORE_FILE_PATTERNS + limits.extra_ignore_patterns

    entries: list[FileFingerprint] = []
    counters = {"ignored": 0, "skipped": 0, "errors": 0, "hashed": 0}
    truncated = False

    def add(entry: FileFingerprint) -> bool:
        nonlocal truncated
        if len(entries) >= limits.max_files:
            truncated = True
            counters["skipped"] += 1
            return False
        entries.append(entry)
        return True

    def walk(directory: Path, relative_dir: str, depth: int) -> None:
        nonlocal truncated
        try:
            children = sorted(os.scandir(directory), key=lambda e: e.name)
        except OSError:
            counters["errors"] += 1
            return
        for child in children:
            relative = f"{relative_dir}/{child.name}" if relative_dir \
                else child.name
            shown = redact_text(relative)
            try:
                info = child.stat(follow_symlinks=False)
            except OSError:
                counters["errors"] += 1
                add(FileFingerprint(_path_id(relative), shown, "other", 0,
                                    None, note="unreadable",
                                    relative_path=relative))
                continue
            mode = info.st_mode
            if stat.S_ISLNK(mode):
                try:
                    target = os.readlink(child.path)
                except OSError:
                    target = ""
                    counters["errors"] += 1
                add(FileFingerprint(
                    _path_id(relative), shown, "symlink", info.st_size, None,
                    note="symlink-not-followed",
                    target_hash=hashlib.sha256(
                        target.encode("utf-8", "surrogateescape")).hexdigest(),
                    relative_path=relative))
                continue
            if stat.S_ISDIR(mode):
                if child.name.casefold() in ignore_dirs:
                    counters["ignored"] += 1
                    continue
                if depth >= limits.max_depth:
                    truncated = True
                    counters["skipped"] += 1
                    continue
                if add(FileFingerprint(_path_id(relative), shown, "dir", 0,
                                       None, relative_path=relative)):
                    walk(Path(child.path), relative, depth + 1)
                continue
            if not stat.S_ISREG(mode):
                add(FileFingerprint(_path_id(relative), shown, "other",
                                    info.st_size, None,
                                    note="special-not-read",
                                    relative_path=relative))
                continue
            if any(fnmatch.fnmatchcase(child.name, pattern)
                   for pattern in ignore_patterns):
                counters["ignored"] += 1
                continue
            sensitive = _is_sensitive_name(child.name)
            executable = bool(mode & 0o111)
            if sensitive:
                # Nem hash: hash de segredo em relatório permite chute
                # offline.  Tamanho basta p/ diff parcial (não verificado).
                add(FileFingerprint(_path_id(relative), shown, "file",
                                    info.st_size, None, executable,
                                    sensitive=True,
                                    note="sensitive-not-read",
                                    relative_path=relative))
                continue
            if info.st_size > limits.max_file_bytes:
                add(FileFingerprint(_path_id(relative), shown, "file",
                                    info.st_size, None, executable,
                                    note="oversized",
                                    relative_path=relative))
                continue
            if counters["hashed"] + info.st_size > limits.max_total_bytes:
                truncated = True
                add(FileFingerprint(_path_id(relative), shown, "file",
                                    info.st_size, None, executable,
                                    note="budget-exceeded",
                                    relative_path=relative))
                continue
            try:
                digest = _hash_file(Path(child.path), info)
            except OSError:
                digest = None
                counters["errors"] += 1
                add(FileFingerprint(_path_id(relative), shown, "file",
                                    info.st_size, None, executable,
                                    note="unreadable",
                                    relative_path=relative))
                continue
            if digest is None:
                counters["errors"] += 1
                add(FileFingerprint(_path_id(relative), shown, "file",
                                    info.st_size, None, executable,
                                    note="unstable",
                                    relative_path=relative))
                continue
            counters["hashed"] += info.st_size
            add(FileFingerprint(_path_id(relative), shown, "file",
                                info.st_size, digest, executable,
                                relative_path=relative))

    walk(root_resolved, "", 0)
    entries.sort(key=lambda entry: entry.relative_path)
    return WorkspaceSnapshot(
        root_name=redact_text(root_resolved.name),
        taken_at=datetime.now(UTC).isoformat(),
        entries=tuple(entries), truncated=truncated,
        ignored_count=counters["ignored"], skipped_count=counters["skipped"],
        error_count=counters["errors"], hashed_bytes=counters["hashed"],
        limits=limits, root_resolved=str(root_resolved))


@dataclass(frozen=True)
class WorkspaceChange:
    path: str               # redigido
    kind: str
    before_size: int | None
    after_size: int | None
    before_sha256: str | None
    after_sha256: str | None
    note: str = ""

    def to_dict(self) -> dict:
        return dict(self.__dict__)


@dataclass(frozen=True)
class WorkspaceDiff:
    created: tuple[WorkspaceChange, ...]
    modified: tuple[WorkspaceChange, ...]
    removed: tuple[WorkspaceChange, ...]
    unverified: tuple[WorkspaceChange, ...]
    unchanged_count: int
    incomplete: bool        # truncado/erro/não verificado: não é prova total

    @property
    def changed_paths(self) -> tuple[str, ...]:
        """Caminhos redigidos p/ ExecutionEvidence.files_changed (sem dirs)."""
        paths = [change.path for group in
                 (self.created, self.modified, self.removed)
                 for change in group if change.kind != "dir"]
        return tuple(sorted(paths))

    def to_dict(self) -> dict:
        def group(changes: tuple[WorkspaceChange, ...]) -> dict:
            shown = changes[:_MAX_REPORT_ITEMS]
            return {"count": len(changes),
                    "items": [change.to_dict() for change in shown],
                    "truncated": len(changes) > len(shown)}

        return {
            "created": group(self.created), "modified": group(self.modified),
            "removed": group(self.removed),
            "unverified": group(self.unverified),
            "unchanged_count": self.unchanged_count,
            "incomplete": self.incomplete,
            "changed_paths": list(self.changed_paths[:_MAX_REPORT_ITEMS]),
        }


def _change(before: FileFingerprint | None,
            after: FileFingerprint | None, note: str = "") -> WorkspaceChange:
    entry = after or before
    assert entry is not None
    return WorkspaceChange(
        path=entry.path, kind=entry.kind,
        before_size=before.size if before else None,
        after_size=after.size if after else None,
        before_sha256=before.sha256 if before else None,
        after_sha256=after.sha256 if after else None,
        note=note or (after.note if after else before.note if before else ""))


def diff_snapshots(before: WorkspaceSnapshot,
                   after: WorkspaceSnapshot) -> WorkspaceDiff:
    """Diff por caminho; conteúdo não lido nunca conta como inalterado."""
    if not isinstance(before, WorkspaceSnapshot) \
            or not isinstance(after, WorkspaceSnapshot):
        raise ValueError("diff_snapshots espera dois WorkspaceSnapshot")
    old = {entry.path_id: entry for entry in before.entries}
    new = {entry.path_id: entry for entry in after.entries}
    created, modified, removed, unverified = [], [], [], []
    unchanged = 0
    for path_id in sorted(set(old) | set(new),
                          key=lambda pid: (new.get(pid) or old[pid]).path):
        prev, curr = old.get(path_id), new.get(path_id)
        if prev is None:
            created.append(_change(None, curr))
        elif curr is None:
            removed.append(_change(prev, None))
        elif prev.kind != curr.kind or prev.size != curr.size \
                or prev.executable != curr.executable \
                or prev.target_hash != curr.target_hash \
                or (prev.sha256 is not None and curr.sha256 is not None
                    and prev.sha256 != curr.sha256):
            modified.append(_change(prev, curr))
        elif prev.kind == "dir":
            unchanged += 1
        elif prev.sha256 is None or curr.sha256 is None:
            # Sensível/teto/erro dos dois lados com mesmo tamanho: o
            # conteúdo pode ter mudado sem a evidência saber.
            unverified.append(_change(prev, curr, note=curr.note or prev.note))
        else:
            unchanged += 1
    incomplete = bool(before.truncated or after.truncated
                      or before.error_count or after.error_count
                      or unverified)
    return WorkspaceDiff(tuple(created), tuple(modified), tuple(removed),
                         tuple(unverified), unchanged, incomplete)


@dataclass(frozen=True)
class IsolatedCopy:
    destination: str
    source_snapshot: WorkspaceSnapshot
    copy_snapshot: WorkspaceSnapshot
    excluded: tuple[str, ...]   # redigidos: sensível/symlink/especial
    verified: bool              # hashes da cópia conferem com a origem


def _copy_file_verified(source: Path, destination: Path,
                        entry: FileFingerprint) -> None:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    digest = hashlib.sha256()
    destination.parent.mkdir(parents=True, exist_ok=True)
    with os.fdopen(os.open(source, flags), "rb") as reader, \
            open(destination, "xb") as writer:
        while chunk := reader.read(_CHUNK):
            digest.update(chunk)
            writer.write(chunk)
    if digest.hexdigest() != entry.sha256:
        raise ValueError(f"cópia divergiu da origem: {entry.path}")
    os.chmod(destination, 0o755 if entry.executable else 0o644)


def prepare_isolated_copy(source, destination,
                          limits: WorkspaceLimits | None = None
                          ) -> IsolatedCopy:
    """Copia ``source`` p/ ``destination`` novo/vazio, verificando hashes.

    Recusa (sem copiar) snapshot truncado/com erro ou arquivo regular
    acima do teto — cópia parcial silenciosa seria evidência falsa.
    Sensível/symlink/especial são excluídos e listados; ignorados
    (.git/build/cache) não são copiados.  A origem nunca é modificada.
    """
    limits = limits or WorkspaceLimits()
    if not isinstance(destination, (str, Path)) \
            or not str(destination).strip():
        raise ValueError("destination deve ser caminho não vazio")
    dest = Path(destination)
    if dest.is_symlink():
        raise ValueError("destination não pode ser symlink")
    if dest.exists() and (not dest.is_dir() or any(dest.iterdir())):
        raise ValueError("destination deve não existir ou ser pasta vazia")
    snapshot = snapshot_workspace(source, limits)
    source_resolved = Path(snapshot.root_resolved)
    dest_resolved = dest.resolve()
    if dest_resolved == source_resolved \
            or dest_resolved.is_relative_to(source_resolved) \
            or source_resolved.is_relative_to(dest_resolved):
        raise ValueError("destination não pode ficar dentro da origem "
                         "nem conter a origem")
    if snapshot.truncated or snapshot.error_count:
        raise ValueError("snapshot da origem truncado/com erro; "
                         "cópia isolada recusada (aumente os tetos)")
    oversized = [e.path for e in snapshot.entries
                 if e.kind == "file" and not e.sensitive and e.sha256 is None]
    if oversized:
        raise ValueError("arquivo acima do teto não é copiado em silêncio: "
                         + ", ".join(oversized[:5]))
    dest.mkdir(parents=True, exist_ok=True)
    excluded: list[str] = []
    for entry in snapshot.entries:
        target = dest / entry.relative_path
        if entry.kind == "dir":
            target.mkdir(parents=True, exist_ok=True)
        elif entry.kind == "file" and not entry.sensitive:
            _copy_file_verified(source_resolved / entry.relative_path,
                                target, entry)
        else:
            excluded.append(entry.path)
    copy_snapshot = snapshot_workspace(dest, limits)
    diff = diff_snapshots(snapshot, copy_snapshot)
    unexpected = [change for group in (diff.created, diff.modified)
                  for change in group]
    unexpected += [change for change in diff.removed
                   if change.path not in excluded]
    if unexpected or copy_snapshot.truncated or copy_snapshot.error_count:
        raise ValueError("verificação da cópia isolada falhou: "
                         + ", ".join(c.path for c in unexpected[:5]))
    return IsolatedCopy(str(dest), snapshot, copy_snapshot,
                        tuple(sorted(excluded)), verified=True)


class IsolatedWorkspace:
    """Cópia temporária verificada; ``diff()`` compara com o início dela.

    Uso: ``with IsolatedWorkspace(origem) as ws: ... ws.path ...;
    evidencia = ws.diff()``.  A pasta temporária é removida na saída —
    a evidência (hashes/diff redigidos) é o que fica, não a cópia.
    """

    def __init__(self, source, limits: WorkspaceLimits | None = None):
        self._source = source
        self._limits = limits or WorkspaceLimits()
        self._tmp: tempfile.TemporaryDirectory | None = None
        self.copy: IsolatedCopy | None = None
        self.path: str = ""

    def __enter__(self) -> "IsolatedWorkspace":
        self._tmp = tempfile.TemporaryDirectory(
            prefix="lume-fabrica-workspace-")
        try:
            self.copy = prepare_isolated_copy(
                self._source, Path(self._tmp.name) / "workspace",
                self._limits)
        except BaseException:
            self._tmp.cleanup()
            self._tmp = None
            raise
        self.path = self.copy.destination
        return self

    def diff(self) -> WorkspaceDiff:
        if self.copy is None:
            raise ValueError("IsolatedWorkspace fora do bloco with")
        return diff_snapshots(
            self.copy.copy_snapshot,
            snapshot_workspace(self.path, self._limits))

    def __exit__(self, *exc) -> None:
        if self._tmp is not None:
            self._tmp.cleanup()
            self._tmp = None


def changed_files_provider(before: WorkspaceSnapshot,
                           limits: WorkspaceLimits | None = None
                           ) -> Callable[[str], tuple[str, ...]]:
    """Provider p/ ``SubprocessExecutor(changed_files=...)``.

    Levanta em diff incompleto/acima do teto da evidência: o executor já
    traduz isso p/ ``files_changed_known=False`` em vez de lista parcial
    fingindo ser completa.
    """
    if not isinstance(before, WorkspaceSnapshot):
        raise ValueError("before deve ser WorkspaceSnapshot")

    def provider(workdir: str) -> tuple[str, ...]:
        if str(Path(workdir).resolve()) != before.root_resolved:
            raise ValueError("workdir difere da raiz do snapshot inicial")
        diff = diff_snapshots(before, snapshot_workspace(workdir, limits))
        if diff.incomplete:
            raise ValueError("diff de workspace incompleto/não verificado")
        if len(diff.changed_paths) > _MAX_REPORT_ITEMS:
            raise ValueError("arquivos alterados acima do teto da evidência")
        return diff.changed_paths

    return provider


def apply_workspace_diff(evidence, diff: WorkspaceDiff):
    """Nova ``ExecutionEvidence`` com files_changed vindo do diff."""
    from .executors import ExecutionEvidence

    if not isinstance(evidence, ExecutionEvidence):
        raise ValueError("evidence deve ser ExecutionEvidence")
    if not isinstance(diff, WorkspaceDiff):
        raise ValueError("diff deve ser WorkspaceDiff")
    paths = diff.changed_paths
    return replace(
        evidence,
        files_changed=paths[:_MAX_REPORT_ITEMS],
        files_changed_known=not diff.incomplete
        and len(paths) <= _MAX_REPORT_ITEMS)
