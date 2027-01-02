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
e com custo controlado, poderia operar.  Arquivo acima do teto, sensível,
hardlink (``st_nlink > 1``: pode apontar p/ fora do workspace) ou
ilegível entra como *não verificado*, nunca como "inalterado"; área
ignorada (.git/build/cache) presente torna o diff *incompleto*, porque
mudança lá dentro é invisível a esta evidência.  Integridade ≠
autenticidade: hash detecta divergência entre dois lados, mas snapshot/
diff são dados sem assinatura — quem pode forjar o manifesto inteiro
pode fazê-lo casar; ``diff_snapshots``/``apply_workspace_diff`` só
recusam manifesto internamente inconsistente (duplicado, ``path_id``
que não casa com o caminho, escape absoluto/"..").  Travessia e cópia
usam ``dir_fd`` + ``O_NOFOLLOW`` por componente (symlink trocado no
meio não redireciona leitura/escrita); resta TOCTOU nos componentes
ancestrais do caminho da raiz/destino antes da abertura do fd inicial,
e a cópia com falha faz rollback do que criou (best-effort), sem
prometer atomicidade contra queda de energia/processo.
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
    # Mesma regra de security._is_sensitive_name: as duas cópias já
    # divergiram (id_rsa/secrets.* escapavam aqui, sonda 2026-12-31
    # 08:29) — manter os dois lados idênticos ao alterar.
    lowered = name.casefold()
    if lowered in SENSITIVE_FILENAMES or lowered.endswith(SENSITIVE_SUFFIXES):
        return True
    if lowered == ".env" or (lowered.startswith(".env.")
                             and not lowered.endswith(".example")):
        return True
    if lowered.startswith("service-account") and lowered.endswith(".json"):
        return True
    if lowered.startswith("secrets."):
        return True
    # Chave SSH sem extensão (id_rsa); a pública (.pub) não é segredo.
    stem = lowered.split(".", 1)[0]
    return stem in ("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa") \
        and not lowered.endswith(".pub")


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
    note: str = ""          # sensitive-not-read|hardlink-not-read|oversized|...
    target_hash: str | None = None   # symlink: hash do alvo, alvo nunca seguido
    # Caminho cru só em memória p/ copiar; fora de repr/relatório.
    relative_path: str = field(default="", repr=False, compare=False)
    mode: int = 0           # bits de permissão (0o7777, incl. setuid/sticky)

    def to_dict(self) -> dict:
        return {
            "path": self.path, "kind": self.kind, "size": self.size,
            "sha256": self.sha256, "executable": self.executable,
            "sensitive": self.sensitive, "note": self.note,
            "target_hash": self.target_hash, "mode": self.mode,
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
        """Completo só se nada foi ignorado/pulado e tudo foi lido.

        Sensível/hardlink/teto/especial sem hash e área ignorada são
        evidência parcial: ``complete`` não pode fingir o contrário.
        Symlink conta como verificado pelo hash do alvo (nunca seguido).
        """
        if self.truncated or self.error_count or self.ignored_count \
                or self.skipped_count:
            return False
        return all(
            entry.sha256 is not None if entry.kind == "file"
            else entry.target_hash is not None if entry.kind == "symlink"
            else entry.kind == "dir"
            for entry in self.entries)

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


_HEX64 = frozenset("0123456789abcdef")


def _is_hex64(value) -> bool:
    return isinstance(value, str) and len(value) == 64 \
        and all(char in _HEX64 for char in value)


def _relative_parts(relative) -> tuple[str, ...] | None:
    """Partes de caminho relativo seguro, ou None (absoluto/".."/vazio)."""
    if not isinstance(relative, str) or not relative \
            or relative.startswith("/") or "\x00" in relative:
        return None
    parts = tuple(relative.split("/"))
    if any(part in ("", ".", "..") for part in parts):
        return None
    return parts


def _validate_snapshot(snapshot: WorkspaceSnapshot, label: str) -> None:
    """Recusa manifesto internamente inconsistente (não autentica origem).

    Snapshot real sempre satisfaz: ``path_id`` é o hash do caminho cru,
    caminho redigido casa com o cru, sem duplicados, hash/modo/tamanho
    bem formados e sensível nunca com hash.  Duplicado silencioso ou
    ``path_id`` de outro caminho esconderia arquivo do diff.
    """
    if not isinstance(snapshot.entries, tuple) \
            or not isinstance(snapshot.limits, WorkspaceLimits) \
            or not isinstance(snapshot.truncated, bool):
        raise ValueError(f"{label}: snapshot malformado")
    for counter in (snapshot.ignored_count, snapshot.skipped_count,
                    snapshot.error_count, snapshot.hashed_bytes):
        if isinstance(counter, bool) or not isinstance(counter, int) \
                or counter < 0:
            raise ValueError(f"{label}: contador inválido")
    seen_ids: set[str] = set()
    seen_paths: set[str] = set()
    for entry in snapshot.entries:
        if not isinstance(entry, FileFingerprint) \
                or entry.kind not in ("file", "dir", "symlink", "other") \
                or isinstance(entry.size, bool) \
                or not isinstance(entry.size, int) or entry.size < 0 \
                or isinstance(entry.mode, bool) \
                or not isinstance(entry.mode, int) \
                or not 0 <= entry.mode <= 0o7777 \
                or not _is_hex64(entry.path_id) \
                or (entry.sha256 is not None
                    and not _is_hex64(entry.sha256)) \
                or (entry.target_hash is not None
                    and not _is_hex64(entry.target_hash)):
            raise ValueError(f"{label}: entrada malformada")
        parts = _relative_parts(entry.relative_path)
        if parts is None or entry.path_id != _path_id(entry.relative_path) \
                or entry.path != redact_text(entry.relative_path):
            raise ValueError(f"{label}: caminho não casa com path_id")
        if entry.path_id in seen_ids or entry.relative_path in seen_paths:
            raise ValueError(f"{label}: entrada duplicada no manifesto")
        seen_ids.add(entry.path_id)
        seen_paths.add(entry.relative_path)
        if entry.kind == "file":
            if entry.executable != bool(entry.mode & 0o111) \
                    or (entry.sensitive and entry.sha256 is not None) \
                    or (_is_sensitive_name(parts[-1])
                        and not entry.sensitive):
                raise ValueError(f"{label}: arquivo sensível/modo "
                                 "inconsistente no manifesto")


def _hash_file_at(dir_fd: int, name: str,
                  expected: os.stat_result) -> str | None:
    """Hash via dir_fd sem seguir symlink; None se mudou durante a leitura."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    digest = hashlib.sha256()
    read = 0
    with os.fdopen(os.open(name, flags, dir_fd=dir_fd), "rb") as handle:
        before = os.fstat(handle.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 \
                or (before.st_ino, before.st_size, before.st_mtime_ns) != (
                    expected.st_ino, expected.st_size,
                    expected.st_mtime_ns):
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

    def walk(dir_fd: int, relative_dir: str, depth: int) -> None:
        # Travessia por dir_fd: trocar um componente do caminho por
        # symlink depois do stat não redireciona scandir/hash p/ fora.
        nonlocal truncated
        try:
            with os.scandir(dir_fd) as scan:
                children = sorted(scan, key=lambda e: e.name)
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
            perm = stat.S_IMODE(mode)
            if stat.S_ISLNK(mode):
                try:
                    target = os.readlink(child.name, dir_fd=dir_fd)
                except OSError:
                    target = ""
                    counters["errors"] += 1
                add(FileFingerprint(
                    _path_id(relative), shown, "symlink", info.st_size, None,
                    note="symlink-not-followed",
                    target_hash=hashlib.sha256(
                        target.encode("utf-8", "surrogateescape")).hexdigest(),
                    relative_path=relative, mode=perm))
                continue
            if stat.S_ISDIR(mode):
                if child.name.casefold() in ignore_dirs:
                    counters["ignored"] += 1
                    continue
                if depth >= limits.max_depth:
                    truncated = True
                    counters["skipped"] += 1
                    continue
                if len(entries) >= limits.max_files:
                    add(FileFingerprint(_path_id(relative), shown, "dir", 0,
                                        None, relative_path=relative,
                                        mode=perm))
                    continue
                try:
                    child_fd = os.open(
                        child.name,
                        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                        | getattr(os, "O_NOFOLLOW", 0), dir_fd=dir_fd)
                except OSError:
                    counters["errors"] += 1
                    add(FileFingerprint(_path_id(relative), shown, "dir", 0,
                                        None, note="unreadable",
                                        relative_path=relative, mode=perm))
                    continue
                try:
                    if os.fstat(child_fd).st_ino != info.st_ino:
                        counters["errors"] += 1
                        add(FileFingerprint(
                            _path_id(relative), shown, "dir", 0, None,
                            note="unstable", relative_path=relative,
                            mode=perm))
                        continue
                    if add(FileFingerprint(_path_id(relative), shown, "dir",
                                           0, None,
                                           relative_path=relative,
                                           mode=perm)):
                        walk(child_fd, relative, depth + 1)
                finally:
                    os.close(child_fd)
                continue
            if not stat.S_ISREG(mode):
                add(FileFingerprint(_path_id(relative), shown, "other",
                                    info.st_size, None,
                                    note="special-not-read",
                                    relative_path=relative, mode=perm))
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
                                    relative_path=relative, mode=perm))
                continue
            if info.st_nlink > 1:
                # Hardlink pode apontar p/ arquivo sensível fora do
                # workspace com nome inocente: nem hash, nem cópia.
                add(FileFingerprint(_path_id(relative), shown, "file",
                                    info.st_size, None, executable,
                                    note="hardlink-not-read",
                                    relative_path=relative, mode=perm))
                continue
            if info.st_size > limits.max_file_bytes:
                add(FileFingerprint(_path_id(relative), shown, "file",
                                    info.st_size, None, executable,
                                    note="oversized",
                                    relative_path=relative, mode=perm))
                continue
            if counters["hashed"] + info.st_size > limits.max_total_bytes:
                truncated = True
                add(FileFingerprint(_path_id(relative), shown, "file",
                                    info.st_size, None, executable,
                                    note="budget-exceeded",
                                    relative_path=relative, mode=perm))
                continue
            try:
                digest = _hash_file_at(dir_fd, child.name, info)
            except OSError:
                digest = None
                counters["errors"] += 1
                add(FileFingerprint(_path_id(relative), shown, "file",
                                    info.st_size, None, executable,
                                    note="unreadable",
                                    relative_path=relative, mode=perm))
                continue
            if digest is None:
                counters["errors"] += 1
                add(FileFingerprint(_path_id(relative), shown, "file",
                                    info.st_size, None, executable,
                                    note="unstable",
                                    relative_path=relative, mode=perm))
                continue
            counters["hashed"] += info.st_size
            add(FileFingerprint(_path_id(relative), shown, "file",
                                info.st_size, digest, executable,
                                relative_path=relative, mode=perm))

    try:
        root_fd = os.open(root_resolved,
                          os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                          | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        raise ValueError("root deve ser diretório real "
                         "(não symlink/arquivo)") from exc
    try:
        walk(root_fd, "", 0)
    finally:
        os.close(root_fd)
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
    """Diff por caminho; conteúdo não lido nunca conta como inalterado.

    Manifesto inconsistente (duplicado, ``path_id`` de outro caminho)
    é recusado; área ignorada presente ou limites diferentes entre os
    lados tornam o diff incompleto (mudança invisível não é "nada
    mudou").  Symlink com mesmo hash de alvo conta inalterado: o alvo
    nunca é seguido, e arquivo-alvo dentro do workspace tem entrada
    própria.
    """
    if not isinstance(before, WorkspaceSnapshot) \
            or not isinstance(after, WorkspaceSnapshot):
        raise ValueError("diff_snapshots espera dois WorkspaceSnapshot")
    _validate_snapshot(before, "before")
    _validate_snapshot(after, "after")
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
                or prev.mode != curr.mode \
                or prev.sensitive != curr.sensitive \
                or prev.target_hash != curr.target_hash \
                or (prev.sha256 is not None and curr.sha256 is not None
                    and prev.sha256 != curr.sha256):
            modified.append(_change(prev, curr))
        elif prev.kind in ("dir", "symlink"):
            unchanged += 1
        elif prev.sha256 is None or curr.sha256 is None:
            # Sensível/hardlink/teto/erro dos dois lados com mesmo
            # tamanho: o conteúdo pode ter mudado sem a evidência saber.
            unverified.append(_change(prev, curr, note=curr.note or prev.note))
        else:
            unchanged += 1
    incomplete = bool(before.truncated or after.truncated
                      or before.error_count or after.error_count
                      or before.ignored_count or after.ignored_count
                      or before.skipped_count or after.skipped_count
                      or before.limits != after.limits
                      or unverified)
    return WorkspaceDiff(tuple(created), tuple(modified), tuple(removed),
                         tuple(unverified), unchanged, incomplete)


@dataclass(frozen=True)
class IsolatedCopy:
    destination: str
    source_snapshot: WorkspaceSnapshot
    copy_snapshot: WorkspaceSnapshot
    excluded: tuple[str, ...]   # redigidos: sensível/symlink/especial
    verified: bool              # entradas copiadas conferem com a origem
    ignored_count: int = 0      # .git/build/cache não copiados (só contagem)


def _open_dir_at(parent_fd: int, name: str) -> int:
    return os.open(name, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                   | getattr(os, "O_NOFOLLOW", 0), dir_fd=parent_fd)


def _copy_file_verified(source_dir_fd: int, dest_dir_fd: int, name: str,
                        entry: FileFingerprint) -> None:
    """Copia 1 arquivo entre dir_fds; divergência apaga o parcial."""
    digest = hashlib.sha256()
    reader_fd = os.open(name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
                        dir_fd=source_dir_fd)
    try:
        info = os.fstat(reader_fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 \
                or info.st_size != entry.size \
                or stat.S_IMODE(info.st_mode) != entry.mode:
            raise ValueError(f"origem mudou desde o snapshot: {entry.path}")
        writer_fd = os.open(
            name, os.O_WRONLY | os.O_CREAT | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=dest_dir_fd)
        try:
            with os.fdopen(reader_fd, "rb") as reader, \
                    os.fdopen(writer_fd, "wb") as writer:
                reader_fd = writer_fd = -1
                while chunk := reader.read(_CHUNK):
                    digest.update(chunk)
                    writer.write(chunk)
                os.fchmod(writer.fileno(), entry.mode & 0o777)
        except BaseException:
            try:
                os.unlink(name, dir_fd=dest_dir_fd)
            except OSError:
                pass
            raise
    finally:
        for fd in (reader_fd, writer_fd if "writer_fd" in dir() else -1):
            if fd >= 0:
                os.close(fd)
    if digest.hexdigest() != entry.sha256:
        try:
            os.unlink(name, dir_fd=dest_dir_fd)
        except OSError:
            pass
        raise ValueError(f"cópia divergiu da origem: {entry.path}")


def prepare_isolated_copy(source, destination,
                          limits: WorkspaceLimits | None = None
                          ) -> IsolatedCopy:
    """Copia ``source`` p/ ``destination`` novo/vazio, verificando hashes.

    Recusa (sem copiar) snapshot truncado/com erro, arquivo regular não
    verificado (teto/hardlink) ou modo especial (setuid/setgid/sticky)
    — cópia parcial silenciosa seria evidência falsa.  Sensível/
    symlink/especial são excluídos e listados; ignorados
    (.git/build/cache) não são copiados e entram só como contagem
    (``ignored_count``), logo ``verified`` cobre as entradas copiadas,
    não a árvore inteira.  Destino é reconferido depois do snapshot e
    toda escrita é por ``dir_fd`` (symlink trocado no meio não
    redireciona); falha depois de criar o destino faz rollback do que
    foi criado (destino pré-existente vazio volta a ficar vazio).
    A origem nunca é modificada.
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
    dest_resolved_before = dest.resolve()
    snapshot = snapshot_workspace(source, limits)
    _validate_snapshot(snapshot, "source")
    source_resolved = Path(snapshot.root_resolved)
    # Reconferir o destino: ele pode ter virado symlink/outra pasta
    # durante o snapshot (TOCTOU) — escrever seguiria o symlink.
    if dest.is_symlink() or dest.resolve() != dest_resolved_before:
        raise ValueError("destination mudou durante o snapshot; "
                         "cópia isolada recusada")
    dest_resolved = dest_resolved_before
    if dest_resolved == source_resolved \
            or dest_resolved.is_relative_to(source_resolved) \
            or source_resolved.is_relative_to(dest_resolved):
        raise ValueError("destination não pode ficar dentro da origem "
                         "nem conter a origem")
    if dest.exists() and (not dest.is_dir() or any(dest.iterdir())):
        raise ValueError("destination deve não existir ou ser pasta vazia")
    if snapshot.truncated or snapshot.error_count:
        raise ValueError("snapshot da origem truncado/com erro; "
                         "cópia isolada recusada (aumente os tetos)")
    unverified = [e.path for e in snapshot.entries
                  if e.kind == "file" and not e.sensitive
                  and e.sha256 is None]
    if unverified:
        raise ValueError("arquivo não verificado (teto/hardlink) não é "
                         "copiado em silêncio: "
                         + ", ".join(unverified[:5]))
    special_mode = [e.path for e in snapshot.entries
                    if e.kind in ("file", "dir") and e.mode & 0o7000]
    if special_mode:
        raise ValueError("modo especial (setuid/setgid/sticky) não é "
                         "copiado: " + ", ".join(special_mode[:5]))

    created_dest = not dest_resolved.exists()
    missing_ancestors: list[Path] = []
    ancestor = dest_resolved.parent
    while created_dest and not ancestor.exists():
        missing_ancestors.append(ancestor)
        ancestor = ancestor.parent
    excluded: list[str] = []
    created_files: list[tuple[str, ...]] = []
    created_dirs: list[tuple[str, ...]] = []
    source_fds: dict[tuple[str, ...], int] = {}
    dest_fds: dict[tuple[str, ...], int] = {}

    def dir_fd(cache, root_fd, parts, create=False):
        if parts in cache:
            return cache[parts]
        parent_fd = dir_fd(cache, root_fd, parts[:-1], create) \
            if len(parts) > 1 else root_fd
        if create:
            try:
                os.mkdir(parts[-1], 0o777, dir_fd=parent_fd)
            except FileExistsError:
                pass  # conferido abaixo: tem de ser dir real nosso
            else:
                created_dirs.append(parts)
        fd = _open_dir_at(parent_fd, parts[-1])
        cache[parts] = fd
        return fd

    def rollback() -> list[str]:
        errors: list[str] = []
        for parts in created_dirs:
            fd = dest_fds.get(parts)
            if fd is not None:
                try:
                    os.fchmod(fd, 0o700)
                except OSError as exc:
                    errors.append(str(exc))
        for parts in sorted(created_files, key=len, reverse=True):
            parent = dest_fds.get(parts[:-1]) if len(parts) > 1 \
                else dest_fds.get(())
            try:
                os.unlink(parts[-1], dir_fd=parent)
            except FileNotFoundError:
                pass
            except OSError as exc:
                errors.append(str(exc))
        for parts in sorted(created_dirs, key=len, reverse=True):
            parent = dest_fds.get(parts[:-1]) if len(parts) > 1 \
                else dest_fds.get(())
            try:
                os.rmdir(parts[-1], dir_fd=parent)
            except FileNotFoundError:
                pass
            except OSError as exc:
                errors.append(str(exc))
        return errors

    try:
        if created_dest:
            dest_resolved.mkdir(parents=True, exist_ok=False)
        source_root_fd = os.open(
            source_resolved, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_NOFOLLOW", 0))
        source_fds[()] = source_root_fd
        dest_root_fd = os.open(
            dest_resolved, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_NOFOLLOW", 0))
        dest_fds[()] = dest_root_fd
        with os.scandir(dest_root_fd) as scan:
            dest_not_empty = any(scan)
        if dest_not_empty:
            raise ValueError("destination deve não existir ou ser "
                             "pasta vazia")
        dir_modes: list[tuple[tuple[str, ...], int]] = []
        for entry in snapshot.entries:
            parts = _relative_parts(entry.relative_path)
            assert parts is not None
            if entry.kind == "dir":
                dir_fd(dest_fds, dest_root_fd, parts, create=True)
                if parts not in created_dirs:
                    raise ValueError("destination já tinha pasta "
                                     f"inesperada: {entry.path}")
                dir_modes.append((parts, entry.mode & 0o777))
            elif entry.kind == "file" and not entry.sensitive:
                source_parent = dir_fd(source_fds, source_root_fd,
                                       parts[:-1]) if len(parts) > 1 \
                    else source_root_fd
                dest_parent = dir_fd(dest_fds, dest_root_fd, parts[:-1],
                                     create=True) if len(parts) > 1 \
                    else dest_root_fd
                _copy_file_verified(source_parent, dest_parent,
                                    parts[-1], entry)
                created_files.append(parts)
            else:
                excluded.append(entry.path)
        for parts, mode in sorted(dir_modes, key=lambda item: len(item[0]),
                                  reverse=True):
            os.fchmod(dest_fds[parts], mode)
        copy_snapshot = snapshot_workspace(dest_resolved, limits)
        diff = diff_snapshots(snapshot, copy_snapshot)
        unexpected = [change for group in (diff.created, diff.modified)
                      for change in group]
        unexpected += [change for change in diff.removed
                       if change.path not in excluded]
        if unexpected or copy_snapshot.truncated \
                or copy_snapshot.error_count:
            raise ValueError("verificação da cópia isolada falhou: "
                             + ", ".join(c.path for c in unexpected[:5]))
    except BaseException as exc:
        rollback_errors = rollback() if dest_fds else []
        for cache in (source_fds, dest_fds):
            for fd in cache.values():
                try:
                    os.close(fd)
                except OSError:
                    pass
        if created_dest:
            for path in [dest_resolved, *missing_ancestors]:
                try:
                    if not path.is_symlink():
                        path.rmdir()
                except OSError:
                    pass
        if rollback_errors and isinstance(exc, Exception):
            raise ValueError(f"{exc}; rollback incompleto: "
                             + "; ".join(rollback_errors[:3])) from exc
        raise
    for cache in (source_fds, dest_fds):
        for fd in cache.values():
            os.close(fd)
    return IsolatedCopy(str(dest_resolved), snapshot, copy_snapshot,
                        tuple(sorted(excluded)), verified=True,
                        ignored_count=snapshot.ignored_count)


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
    _validate_snapshot(before, "before")
    # Sem limites explícitos, reusar os do snapshot inicial: limites
    # diferentes gerariam criado/removido falso (ignore divergente).
    effective_limits = limits if limits is not None else before.limits

    def provider(workdir: str) -> tuple[str, ...]:
        if str(Path(workdir).resolve()) != before.root_resolved:
            raise ValueError("workdir difere da raiz do snapshot inicial")
        diff = diff_snapshots(
            before, snapshot_workspace(workdir, effective_limits))
        if diff.incomplete:
            raise ValueError("diff de workspace incompleto/não verificado")
        if len(diff.changed_paths) > _MAX_REPORT_ITEMS:
            raise ValueError("arquivos alterados acima do teto da evidência")
        return diff.changed_paths

    return provider


def _validate_diff(diff: WorkspaceDiff) -> None:
    """Recusa diff malformado/escape (não autentica a origem do diff)."""
    if not isinstance(diff.incomplete, bool) \
            or isinstance(diff.unchanged_count, bool) \
            or not isinstance(diff.unchanged_count, int) \
            or diff.unchanged_count < 0:
        raise ValueError("diff malformado")
    seen: set[str] = set()
    for group in (diff.created, diff.modified, diff.removed,
                  diff.unverified):
        if not isinstance(group, tuple):
            raise ValueError("diff malformado")
        for change in group:
            if not isinstance(change, WorkspaceChange) \
                    or change.kind not in ("file", "dir", "symlink",
                                           "other") \
                    or _relative_parts(change.path) is None \
                    or change.path in seen:
                raise ValueError("diff com caminho inválido/duplicado")
            seen.add(change.path)
            for size in (change.before_size, change.after_size):
                if size is not None and (isinstance(size, bool)
                                         or not isinstance(size, int)
                                         or size < 0):
                    raise ValueError("diff com tamanho inválido")
            for digest in (change.before_sha256, change.after_sha256):
                if digest is not None and not _is_hex64(digest):
                    raise ValueError("diff com hash inválido")


def apply_workspace_diff(evidence, diff: WorkspaceDiff):
    """Nova ``ExecutionEvidence`` com files_changed vindo do diff."""
    from .executors import ExecutionEvidence

    if not isinstance(evidence, ExecutionEvidence):
        raise ValueError("evidence deve ser ExecutionEvidence")
    if not isinstance(diff, WorkspaceDiff):
        raise ValueError("diff deve ser WorkspaceDiff")
    _validate_diff(diff)
    paths = diff.changed_paths
    return replace(
        evidence,
        files_changed=paths[:_MAX_REPORT_ITEMS],
        files_changed_known=not diff.incomplete
        and len(paths) <= _MAX_REPORT_ITEMS)
