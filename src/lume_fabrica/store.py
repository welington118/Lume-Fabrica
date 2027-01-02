from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import sqlite3
import stat
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

from .agents import AGENTS, AGENTS_BY_ID
from .models import Approval, ApprovalStatus, Project, Task, TaskStatus
from .security import PROTECTED_BRANCHES, normalize_branch, redact_text


def _now() -> str:
    return datetime.now(UTC).isoformat()


# Retry: espera exponencial com teto (30s, 60s, 120s, ... até 1h), p/ falha
# transitória não virar loop quente consumindo tentativas em milissegundos.
RETRY_BASE_SECONDS = 30
RETRY_MAX_SECONDS = 3600
# Tetos de escrita da fila (sonda 2026-12-30 21:59): backoff/stale sem teto
# vazavam OverflowError ou adiavam a tarefa por anos (zumbi com data).
BACKOFF_MAX_SECONDS = 30 * 24 * 3600
STALE_MAX_MINUTES = 30 * 24 * 60


def retry_delay_seconds(attempts: int, *, base: int = RETRY_BASE_SECONDS,
                        cap: int = RETRY_MAX_SECONDS) -> int:
    if attempts < 1:
        return 0
    return min(cap, base * (2 ** (attempts - 1)))


_PROJECT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
# owner/repo do GitHub: sem URL, sem espaços, sem "..", sem começar/terminar mal.
_REPOSITORY_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
_BRANCH_BAD_RE = re.compile(r"[\s~^:?*\[\\\x00-\x1f\x7f]")


def _validate_project(project: Project) -> Project:
    """Valida e normaliza (strip) um Project; ValueError com campo culpado.

    Sem isto, add_project aceitava id vazio/com barra (vira caminho/branch
    depois), repository como URL qualquer, branch com espaços/metacaracteres
    e comandos com quebra de linha — e INSERT OR REPLACE sobrescrevia um
    projeto existente em silêncio, podendo reapontá-lo p/ outro repositório.
    """
    fields = {}
    for name in ("id", "name", "repository", "authorized_branch",
                 "local_path", "test_command", "build_command"):
        value = getattr(project, name, None)
        if not isinstance(value, str):
            raise ValueError(f"project.{name} deve ser texto, não {type(value).__name__}")
        if "\x00" in value:
            raise ValueError(f"project.{name} contém NUL")
        fields[name] = value.strip()
    if not _PROJECT_ID_RE.match(fields["id"]) or ".." in fields["id"]:
        raise ValueError(f"project.id inválido: {fields['id']!r} "
                         "(minúsculas, dígitos, . _ -, até 64, sem '..')")
    if not fields["name"] or len(fields["name"]) > 120 or any(
            ord(c) < 32 or ord(c) == 127 for c in fields["name"]):
        raise ValueError("project.name vazio, >120 ou com controle")
    if not _REPOSITORY_RE.match(fields["repository"]) or ".." in fields["repository"] \
            or fields["repository"].endswith((".git", ".")):
        raise ValueError(f"project.repository inválido: {fields['repository']!r} "
                         "(esperado owner/repo, sem URL)")
    branch = fields["authorized_branch"]
    if (not branch or len(branch) > 200 or _BRANCH_BAD_RE.search(branch)
            or ".." in branch or "//" in branch or branch.startswith(("/", ".", "-"))
            or branch.endswith(("/", ".", ".lock")) or branch in ("@", "HEAD")):
        raise ValueError(f"project.authorized_branch inválida: {branch!r}")
    # Branch autorizada é onde a fábrica pode escrever: main/master/PLAY
    # nunca entram aqui, nem disfarçadas (MAIN, refs/heads/main,
    # origin/PLAY). Sem isto o cadastro aceitava a branch protegida e o
    # payload das tarefas a propagava como destino autorizado.
    if normalize_branch(branch) in PROTECTED_BRANCHES:
        raise ValueError(
            f"project.authorized_branch protegida: {branch!r} "
            "(main/master/PLAY nunca são branch autorizada; use dev isolada)")
    for name in ("test_command", "build_command"):
        if "\n" in fields[name] or "\r" in fields[name] or len(fields[name]) > 500:
            raise ValueError(f"project.{name} com quebra de linha ou >500 caracteres")
    if len(fields["local_path"]) > 1000:
        raise ValueError("project.local_path maior que 1000 caracteres")
    return Project(**fields)


_KIND_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")


def _iso_utc(value, field: str, *, required: bool = False) -> str | None:
    """Timestamp gravado precisa ser ISO com fuso; devolve normalizado UTC.

    Comparações de expiração/backoff são lexicográficas sobre a string:
    '9999-lixo' nunca expira e 'lixo' trava o backoff p/ sempre. Banco
    antigo/adulterado com timestamp ilegível falha fechado, nomeando o
    campo, em vez de circular como válido.
    """
    if value is None:
        if required:
            raise ValueError(f"{field} ausente")
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field} deve ser texto ISO, não {type(value).__name__}")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ValueError(f"{field} não é timestamp ISO: {value!r}") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"{field} sem fuso horário: {value!r}")
    return parsed.astimezone(UTC).isoformat()


def _json_object(value, field: str, max_chars: int) -> dict:
    """payload/result gravados: objeto JSON estrito (sem NaN, sem dup)."""
    if not isinstance(value, str) or len(value) > max_chars:
        raise ValueError(f"{field} deve ser JSON texto de até {max_chars} caracteres")

    def no_dup(pairs):
        obj = {}
        for key, val in pairs:
            if key in obj:
                raise ValueError(f"{field} com chave JSON duplicada: {key}")
            obj[key] = val
        return obj

    def no_const(name):
        raise ValueError(f"{field} com constante JSON inválida: {name}")

    try:
        parsed = json.loads(value, object_pairs_hook=no_dup,
                            parse_constant=no_const)
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"{field} JSON inválido: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"{field} deve ser um objeto JSON, não {type(parsed).__name__}")
    return parsed


def _strict_id(value, field: str) -> int:
    # get_task/get_approval sem isto coagiam True/'1'/1.0 p/ id 1 via
    # afinidade SQLite e vazavam OverflowError p/ id > 2**63-1; os
    # gates (decide/consume/find/request) ja exigem int estrito.
    if isinstance(value, bool) or not isinstance(value, int) \
            or not 1 <= value <= 2**63 - 1:
        raise ValueError(f"{field} deve ser inteiro positivo")
    return value


def _int_field(value, field: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) \
            or not low <= value <= high:
        raise ValueError(f"{field} deve ser inteiro entre {low} e {high}: {value!r}")
    return value


def _strict_json_object(value, field: str) -> None:
    """Objeto JSON estrito na escrita (payload/result da fila).

    Sem isto, chave nao-texto era coagida por json.dumps ({1:'a'} gravava
    {"1":"a"}: repetir o create idempotente virava 'dados divergentes' e a
    evidencia mudava de tipo em silencio), tupla virava lista e set/objeto
    vazava erro generico. Mesmo criterio de payload_hash, sem o teto de
    tamanho dele (result pode ter ate 1_000_000 chars).
    """
    def check(item, depth=0):
        if depth > 20:
            raise ValueError(f"{field} aninhado demais (>20)")
        if item is None or isinstance(item, (bool, int, str)):
            return
        if isinstance(item, float):
            if item != item or item in (float("inf"), float("-inf")):
                raise ValueError(f"{field} não serializável em JSON: float não finito")
            return
        if isinstance(item, list):
            for sub in item:
                check(sub, depth + 1)
            return
        if isinstance(item, dict):
            for key, sub in item.items():
                if not isinstance(key, str):
                    raise ValueError(f"{field} com chave nao-texto: {key!r}")
                check(sub, depth + 1)
            return
        raise ValueError(f"{field} com tipo nao-JSON: {type(item).__name__}")
    if not isinstance(value, dict):
        raise ValueError(f"{field} deve ser um objeto (dict)")
    check(value)


# Completude como evidência consumida (sonda diagnose-complete
# 2026-12-31): status/dashboard só contavam tasks_by_status.done, então
# auditoria/diagnóstico incompleto, antigo (sem "complete") ou adulterado
# (complete=true com finding de não-inspeção, complete não-bool, motivos
# divergentes) parecia concluído limpo. A classificação abaixo é
# fail-closed e nunca ecoa valor gravado (motivo desconhecido pode ser
# segredo colado): antigo sem complete = incomplete/complete-missing;
# divergente/inválido = invalid/invalid-result; complete só com tudo
# coerente (topo, analysis/contadores, scanned, findings).
_COMPLETENESS_KINDS = ("analyze", "diagnose", "security-audit")
_ANALYSIS_REASONS = {
    "root-not-found", "scan-error", "root-symlink", "analysis-truncated",
    "extensions-truncated", "markers-truncated", "ignored-entries",
    "symlink-outside-root", "not-analyzed",
}
_SCAN_REASONS = {"scan-error", "scan-truncated", "scan-truncated-file",
                 "symlink-outside-root", "not-scanned"}
_KNOWN_REASONS = _ANALYSIS_REASONS | _SCAN_REASONS | {
    "complete-missing", "invalid-result"}


def _stored_reasons(value) -> set[str] | None:
    if not isinstance(value, list) or any(
            not isinstance(item, str)
            or item not in (_ANALYSIS_REASONS | _SCAN_REASONS)
            for item in value) or len(set(value)) != len(value):
        return None
    return set(value)


def _analysis_state(analysis) -> tuple[bool, set[str]] | None:
    """(complete, motivos) se analysis é coerente consigo; senão None."""
    if not isinstance(analysis, dict):
        return None
    complete = analysis.get("complete")
    reasons = _stored_reasons(analysis.get("incomplete_reasons"))
    if not isinstance(complete, bool) or reasons is None \
            or complete != (not reasons) \
            or not reasons <= _ANALYSIS_REASONS:
        return None
    # Contadores/flags presentes têm de concordar com os motivos:
    # complete=true com ignored_entries>0 é adulteração, não limpo.
    equivalences = (
        ("truncated", "analysis-truncated"),
        ("extensions_truncated", "extensions-truncated"),
        ("android_markers_truncated", "markers-truncated"),
        ("root_symlink", "root-symlink"),
    )
    for field, reason in equivalences:
        if field in analysis:
            if not isinstance(analysis[field], bool) \
                    or analysis[field] != (reason in reasons):
                return None
    counters = (
        ("ignored_entries", "ignored-entries"),
        ("symlinks_skipped_outside", "symlink-outside-root"),
    )
    for field, reason in counters:
        if field in analysis:
            value = analysis[field]
            if isinstance(value, bool) or not isinstance(value, int) \
                    or value < 0 or (value > 0) != (reason in reasons):
                return None
    if "benign_ignored_entries" in analysis:
        # Contador informativo (.git da raiz/__pycache__): nao gera
        # motivo, mas valor invalido e adulteracao.
        value = analysis["benign_ignored_entries"]
        if isinstance(value, bool) or not isinstance(value, int) \
                or value < 0:
            return None
    if "exists" in analysis:
        if not isinstance(analysis["exists"], bool):
            return None
        if analysis["exists"] and "root-not-found" in reasons:
            return None
        if not analysis["exists"] and not reasons & {
                "root-not-found", "not-analyzed"}:
            return None
    if "scan_errors" in analysis:
        value = analysis["scan_errors"]
        if isinstance(value, bool) or not isinstance(value, int) \
                or value < 0:
            return None
        # Raiz ausente conta scan_errors=1 mas o motivo é root-not-found.
        if value > 0 and analysis.get("exists") is True \
                and "scan-error" not in reasons:
            return None
        if "scan-error" in reasons and value == 0:
            return None
    return complete, reasons


def _classify_completeness(kind: str, raw) -> tuple[str, list[str]]:
    """Classe (complete/incomplete/invalid) + motivos contáveis."""
    invalid = ("invalid", ["invalid-result"])
    try:
        result = _json_object(raw, "task.result", 1_000_000)
    except ValueError:
        return invalid
    if "complete" not in result:
        # Resultado antigo, anterior ao campo: cobertura desconhecida
        # não é limpa, mas também não é adulteração provada.
        return "incomplete", ["complete-missing"]
    complete = result["complete"]
    reasons = _stored_reasons(result.get("incomplete_reasons"))
    if not isinstance(complete, bool) or reasons is None \
            or complete != (not reasons):
        return invalid
    if kind == "analyze":
        if _analysis_state(result) != (complete, reasons):
            return invalid
    elif kind == "diagnose":
        if _analysis_state(result.get("analysis")) != (complete, reasons) \
                or not isinstance(result.get("findings"), list):
            return invalid
    else:  # security-audit
        scanned = result.get("scanned")
        findings = result.get("secret_findings")
        if not isinstance(scanned, bool) \
                or not isinstance(findings, list) or any(
                    not isinstance(f, dict)
                    or not isinstance(f.get("kind"), str)
                    for f in findings) \
                or isinstance(result.get("finding_count"), bool) \
                or result.get("finding_count") != len(findings):
            return invalid
        if not scanned:
            if complete or reasons != {"not-scanned"} or findings:
                return invalid
        else:
            state = _analysis_state(result.get("analysis"))
            uninspected = {f["kind"] for f in findings} & _SCAN_REASONS
            if state is None or "not-scanned" in reasons \
                    or "not-analyzed" in state[1] \
                    or not state[1] <= reasons \
                    or not uninspected <= reasons \
                    or not reasons <= state[1] | uninspected:
                return invalid
    return ("complete" if complete else "incomplete"), sorted(reasons)


SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, repository TEXT NOT NULL,
  authorized_branch TEXT NOT NULL, local_path TEXT NOT NULL DEFAULT '',
  test_command TEXT NOT NULL DEFAULT '', build_command TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS agents (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, responsibility TEXT NOT NULL,
  capabilities TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS tasks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id TEXT NOT NULL REFERENCES projects(id),
  agent_id TEXT NOT NULL REFERENCES agents(id),
  title TEXT NOT NULL, kind TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 3,
  payload TEXT NOT NULL DEFAULT '{}',
  result TEXT NOT NULL DEFAULT '{}',
  error TEXT NOT NULL DEFAULT '',
  idempotency_key TEXT UNIQUE,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL, started_at TEXT,
  next_attempt_at TEXT, claim_generation INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS task_dependencies (
  task_id INTEGER NOT NULL REFERENCES tasks(id),
  depends_on INTEGER NOT NULL REFERENCES tasks(id),
  PRIMARY KEY (task_id, depends_on)
);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, task_id INTEGER,
  level TEXT NOT NULL, message TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS approvals (
  id INTEGER PRIMARY KEY AUTOINCREMENT, task_id INTEGER NOT NULL,
  action TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
  payload_hash TEXT NOT NULL DEFAULT '',
  decided_by TEXT NOT NULL DEFAULT '', reason TEXT NOT NULL DEFAULT '',
  retry_count INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL, decided_at TEXT, expires_at TEXT
);
CREATE TABLE IF NOT EXISTS reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT, project_id TEXT NOT NULL,
  title TEXT NOT NULL, body TEXT NOT NULL, created_at TEXT NOT NULL,
  idempotency_key TEXT UNIQUE
);
"""


# Backup/restauracao (sonda export-backup 2026-12-31): nao havia
# export/backup/restore; a copia ingenua so do fabrica.db perdia o que
# estava so no -wal, e reabrir uma copia parcial/estrangeira/corrompida
# recriava tabelas vazias em silencio (dependencia sumia e a tarefa
# dependente executava), aceitava trigger que forjava result, schema
# futuro/desconhecido e orfaos que executavam. A abertura agora valida
# ANTES de mutar (integridade, objetos/colunas/tipos/PK conhecidos,
# versao) e depois de migrar (FK/orfaos, indices unicos); backup usa a
# API sqlite3 (snapshot consistente com WAL) p/ destino novo 0600.
# Banco antigo legitimo (colunas migraveis ausentes, user_version=0)
# segue migrando; parcial COM dados e recusado, nao completado vazio.
# Coerencia != autenticidade: complete forjado coerente segue limite.
SCHEMA_VERSION = 1
APPLICATION_ID = 0x4C554D45  # "LUME"
_EXPECTED_COLUMNS = {
    "projects": (("id", "TEXT", 1), ("name", "TEXT", 0),
                 ("repository", "TEXT", 0), ("authorized_branch", "TEXT", 0),
                 ("local_path", "TEXT", 0), ("test_command", "TEXT", 0),
                 ("build_command", "TEXT", 0)),
    "agents": (("id", "TEXT", 1), ("name", "TEXT", 0),
               ("responsibility", "TEXT", 0), ("capabilities", "TEXT", 0)),
    "tasks": (("id", "INTEGER", 1), ("project_id", "TEXT", 0),
              ("agent_id", "TEXT", 0), ("title", "TEXT", 0),
              ("kind", "TEXT", 0), ("status", "TEXT", 0),
              ("attempts", "INTEGER", 0), ("max_attempts", "INTEGER", 0),
              ("payload", "TEXT", 0), ("result", "TEXT", 0),
              ("error", "TEXT", 0), ("idempotency_key", "TEXT", 0),
              ("created_at", "TEXT", 0), ("updated_at", "TEXT", 0),
              ("started_at", "TEXT", 0), ("next_attempt_at", "TEXT", 0),
              ("claim_generation", "INTEGER", 0)),
    "task_dependencies": (("task_id", "INTEGER", 1),
                          ("depends_on", "INTEGER", 2)),
    "events": (("id", "INTEGER", 1), ("task_id", "INTEGER", 0),
               ("level", "TEXT", 0), ("message", "TEXT", 0),
               ("created_at", "TEXT", 0)),
    "approvals": (("id", "INTEGER", 1), ("task_id", "INTEGER", 0),
                  ("action", "TEXT", 0), ("status", "TEXT", 0),
                  ("payload_hash", "TEXT", 0), ("decided_by", "TEXT", 0),
                  ("reason", "TEXT", 0), ("retry_count", "INTEGER", 0),
                  ("created_at", "TEXT", 0), ("decided_at", "TEXT", 0),
                  ("expires_at", "TEXT", 0)),
    "reports": (("id", "INTEGER", 1), ("project_id", "TEXT", 0),
                ("title", "TEXT", 0), ("body", "TEXT", 0),
                ("created_at", "TEXT", 0), ("idempotency_key", "TEXT", 0)),
}
_MIGRATABLE_COLUMNS = {
    "tasks": {"next_attempt_at", "claim_generation"},
    "approvals": {"payload_hash", "decided_by", "reason", "retry_count",
                  "expires_at"},
    "reports": {"idempotency_key"},
}
_ALLOWED_INDEXES = {"reports_idempotency_key": "reports",
                    "fabrica_tasks_idempotency_key": "tasks",
                    "fabrica_reports_idempotency_key": "reports"}
# Definicao (notnull, dflt_value) de TODAS as colunas esperadas
# quando presentes (sondas migracao-geracao e colunas-nao-migaveis
# 2026-12-31): validar so nome/tipo/PK aceitava default venenoso em
# coluna que a escrita omite (tasks.status='done'/attempts=-1/
# result forjado, approvals.status='approved', decided_at
# pre-preenchido) -- a linha nova nascia venenosa sem erro na
# criacao, ou a escrita quebrava com IntegrityError cru quando o
# default sumia. Default de coluna sempre explicita e latente e
# remover NOT NULL enfraquece a definicao: divergencia recusa na
# abertura, antes de mutar. Literal equivalente (parenteses, 00,
# +0, 0.0) nao e adulteracao e e canonizado; expressao nao-literal
# (CURRENT_TIMESTAMP, 1-1) nao casa com o esperado e recusa
# fail-closed. NOT NULL explicito em PK e fortalecimento aceito;
# em coluna comum, nullable->NOT NULL muda a escrita e recusa.
_EXPECTED_DEFS = {
    "projects": {"id": (0, None), "name": (1, None),
                 "repository": (1, None),
                 "authorized_branch": (1, None),
                 "local_path": (1, "''"), "test_command": (1, "''"),
                 "build_command": (1, "''")},
    "agents": {"id": (0, None), "name": (1, None),
               "responsibility": (1, None),
               "capabilities": (1, "'[]'")},
    "tasks": {"id": (0, None), "project_id": (1, None),
              "agent_id": (1, None), "title": (1, None),
              "kind": (1, None), "status": (1, "'pending'"),
              "attempts": (1, "0"), "max_attempts": (1, "3"),
              "payload": (1, "'{}'"), "result": (1, "'{}'"),
              "error": (1, "''"), "idempotency_key": (0, None),
              "created_at": (1, None), "updated_at": (1, None),
              "started_at": (0, None), "next_attempt_at": (0, None),
              "claim_generation": (1, "0")},
    "task_dependencies": {"task_id": (1, None),
                          "depends_on": (1, None)},
    "events": {"id": (0, None), "task_id": (0, None),
               "level": (1, None), "message": (1, None),
               "created_at": (1, None)},
    "approvals": {"id": (0, None), "task_id": (1, None),
                  "action": (1, None), "status": (1, "'pending'"),
                  "payload_hash": (1, "''"), "decided_by": (1, "''"),
                  "reason": (1, "''"), "retry_count": (1, "0"),
                  "created_at": (1, None), "decided_at": (0, None),
                  "expires_at": (0, None)},
    "reports": {"id": (0, None), "project_id": (1, None),
                "title": (1, None), "body": (1, None),
                "created_at": (1, None),
                "idempotency_key": (0, None)},
}

# FK exatas por tabela (sonda ddl-residual 2026-12-31): so tasks e
# task_dependencies declaram FK no schema; as demais tabelas nao tem
# FK (orfaos de approvals/reports/events sao conferidos por join em
# _validate_restored). FK ausente deixava tarefa orfa reivindicar e
# aresta p/ dependencia fantasma ser ignorada; FK extra/destino ou
# coluna errada/acao divergente mudava delete/update (CASCADE
# apagava tarefa/aprovacao/aresta) ou quebrava a escrita com
# IntegrityError cru. Conjunto exato, acoes NO ACTION; forma
# equivalente (REFERENCES sem coluna = PK, FK de tabela) e aceita.
_EXPECTED_FKS = {
    "tasks": {(("project_id",), "projects", ("id",)),
              (("agent_id",), "agents", ("id",))},
    "task_dependencies": {(("task_id",), "tasks", ("id",)),
                          (("depends_on",), "tasks", ("id",))},
}


def _ddl_without_literals(ddl: str, unwrap_quoted: bool = True) -> str:
    """DDL sem literais/comentarios p/ procurar clausulas.

    Texto entre aspas simples e comentario nao sao clausula (default
    'collate nocase' nao e COLLATE); identificador citado ("nocase",
    `nocase`, [nocase]) e desembrulhado p/ a clausula ser vista.
    Com unwrap_quoted=False o identificador citado vira marcador:
    palavra-chave dentro de nome citado (CONSTRAINT "autoincrement",
    [check (], [without rowid]) nao e clausula (sonda recusa-ddl
    2026-12-31: a busca crua no DDL aceitava AUTOINCREMENT so em
    comentario/nome citado -- id reutilizado -- e recusava
    comentario legitimo citando CHECK/WITHOUT ROWID).
    """
    out = []
    i, n = 0, len(ddl)
    while i < n:
        char = ddl[i]
        if ddl.startswith("--", i):
            end = ddl.find("\n", i)
            i = n if end < 0 else end
        elif ddl.startswith("/*", i):
            end = ddl.find("*/", i + 2)
            i = n if end < 0 else end + 2
            out.append(" ")
        elif char == "'":
            i += 1
            while i < n:
                if ddl[i] == "'":
                    if ddl.startswith("''", i):
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            out.append(" '' ")
        elif char in ('"', "`"):
            end = i + 1
            while end < n:
                if ddl[end] == char:
                    if ddl.startswith(char * 2, end):
                        end += 2
                        continue
                    break
                end += 1
            out.append(" " + (ddl[i + 1:end].replace(char * 2, char)
                              if unwrap_quoted else "_quoted_")
                       + " ")
            i = end + 1
        elif char == "[":
            end = ddl.find("]", i + 1)
            end = n if end < 0 else end
            out.append(" " + (ddl[i + 1:end] if unwrap_quoted
                              else "_quoted_") + " ")
            i = end + 1
        else:
            out.append(char)
            i += 1
    return "".join(out)


def _ddl_clause_divergent(ddl: str) -> bool:
    """Clausulas fora do contrato no DDL da tabela.

    COLLATE divergente (NOCASE/RTRIM/desconhecida) muda igualdade e
    unicidade sem mudar nome/tipo/PK/default: status 'PENDING'
    casava 'pending', chave idempotente 'ABC' colidia com 'abc',
    get_project('PROJ') achava 'proj'. BINARY explicito e o padrao
    implicito e e aceito. DEFERRABLE/MATCH nao aparecem em
    pragma_foreign_key_list (MATCH FULL volta como NONE), logo a
    clausula e conferida no DDL: so MATCH SIMPLE e NOT DEFERRABLE
    [INITIALLY IMMEDIATE] sao equivalentes ao padrao. ON CONFLICT
    divergente (sonda sqlite-master) tambem nao aparece em pragma
    algum: REPLACE sobrescrevia projeto/tarefa em duplicata crua,
    IGNORE descartava relatorio duplicado em silencio, ROLLBACK
    desfazia a transacao inteira; so ABORT explicito (o padrao) e
    equivalente. STRICT so no sql mudava a regra de armazenamento
    (blob em coluna TEXT passava a IntegrityError cru).
    """
    text = _ddl_without_literals(ddl)
    if any(m.group(1).upper() != "BINARY" for m in re.finditer(
            r"\bCOLLATE\s+([A-Za-z_][A-Za-z0-9_]*)", text,
            re.IGNORECASE)):
        return True
    if any(m.group(1).upper() != "SIMPLE" for m in re.finditer(
            r"\bMATCH\s+([A-Za-z_][A-Za-z0-9_]*)", text,
            re.IGNORECASE)):
        return True
    if re.search(r"\bINITIALLY\s+DEFERRED\b", text, re.IGNORECASE):
        return True
    for match in re.finditer(r"\bDEFERRABLE\b", text, re.IGNORECASE):
        before = text[:match.start()].rstrip()
        if not re.search(r"\bNOT$", before, re.IGNORECASE):
            return True
    if any(m.group(1).upper() != "ABORT" for m in re.finditer(
            r"\bON\s+CONFLICT\s+([A-Za-z_][A-Za-z0-9_]*)", text,
            re.IGNORECASE)):
        return True
    # STRICT e opcao de tabela apos o fecha-parenteses das colunas
    # (com ou sem WITHOUT ROWID, em qualquer ordem); a palavra em
    # literal/comentario ja foi removida e nome de constraint fica
    # dentro dos parenteses, logo nao casa aqui.
    if re.search(r"\)\s*(?:WITHOUT\s+ROWID\s*,\s*)?STRICT\b",
                 text, re.IGNORECASE):
        return True
    return False


def _master_sql_header_ok(sql, obj_type: str, name: str,
                          tbl_name: str) -> bool:
    """Cabecalho do sql do sqlite_master confere com a entrada.

    O carregador de schema do SQLite ja recusa a maioria das
    adulteracoes de type/name/tbl_name/rootpage/sql (nome no sql
    divergente, rootpage invalido/duplicado/trocado via
    integrity_check, sql NULL/inteiro/blob, entrada duplicada),
    mas CREATE TEMP TABLE no sql de tabela conhecida abria e
    operava (sonda sqlite-master): num dump/restore a tabela
    viraria temporaria e os dados sumiriam do schema principal.
    Cabecalho esperado e CREATE TABLE nome( / CREATE UNIQUE
    INDEX nome ON tbl_name(, com IF NOT EXISTS, citacao e caixa
    equivalentes aceitos (literais/comentarios removidos antes).
    """
    if not isinstance(sql, str):
        return False
    text = _ddl_without_literals(sql)
    if obj_type == "table":
        match = re.match(
            r"\s*CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?"
            r"([A-Za-z_][A-Za-z0-9_]*)\s*\(", text, re.IGNORECASE)
        return bool(match) and match.group(1).lower() == name.lower()
    match = re.match(
        r"\s*CREATE\s+UNIQUE\s+INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?"
        r"([A-Za-z_][A-Za-z0-9_]*)\s+ON\s+"
        r"([A-Za-z_][A-Za-z0-9_]*)\s*\(", text, re.IGNORECASE)
    return bool(match) and match.group(1).lower() == name.lower() \
        and match.group(2).lower() == tbl_name.lower()


def _canonical_default(dflt):
    """Literal de DEFAULT canonizado p/ comparar definicoes.

    None/NULL -> None; texto -> ('str', valor); numero integral ->
    ('int', valor); blob -> ('blob', bytes); qualquer outra
    expressao -> ('expr', texto), que nao casa com literal esperado.
    """
    if dflt is None:
        return None
    text = str(dflt).strip()
    while len(text) >= 2 and text[0] == "(" and text[-1] == ")":
        inner = text[1:-1].strip()
        # So desembrulha se o parenteses externo fecha no fim.
        depth = 0
        wraps = True
        for index, char in enumerate(text):
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0 and index != len(text) - 1:
                    wraps = False
                    break
        if not wraps or depth != 0:
            break
        text = inner
    if text.upper() in ("NULL", ""):
        return None
    if text.upper() in ("TRUE", "FALSE"):
        return ("int", int(text.upper() == "TRUE"))
    if len(text) >= 2 and text[0] == "'" and text[-1] == "'":
        return ("str", text[1:-1].replace("''", "'"))
    if len(text) >= 3 and text[0] in "xX" and text[1] == "'" \
            and text[-1] == "'":
        try:
            return ("blob", bytes.fromhex(text[2:-1]))
        except ValueError:
            return ("expr", text)
    # So literal numerico ASCII do SQLite (sonda recusa-ddl
    # 2026-12-31): int()/float() do Python aceitam digito Unicode
    # (DEFAULT com digito arabico canonizava p/ 3 e abria, mas no
    # SQLite e identificador, nao numero), 0b0 e 1_0; e float nao
    # finito (DEFAULT 1e999, alcancavel) vazava OverflowError cru
    # na abertura em vez de recusa DatabaseError. Fora do padrao
    # ou nao-finito e expressao divergente, fail-closed.
    if not re.fullmatch(
            r"[+-]?(?:0[xX][0-9a-fA-F]+|(?:[0-9]+(?:\.[0-9]*)?|"
            r"\.[0-9]+)(?:[eE][+-]?[0-9]+)?)", text):
        return ("expr", text)
    try:
        return ("int", int(text, 0))
    except ValueError:
        pass
    number = float(text)
    if number != number or number in (float("inf"), float("-inf")):
        return ("expr", text)
    if number == int(number) and abs(number) <= 2**63 - 1:
        return ("int", int(number))
    return ("expr", text)

# Tolerancia de rollback (sonda tolerancia-geracao-lote7 2026-12-31):
# o lote 8 (etapa 16) adiciona tasks.claim_generation; sem tolerancia,
# voltar o codigo ao lote 7 com o banco ja migrado recusa a abertura
# (coluna desconhecida) e o banco fica inacessivel ate roll-forward ou
# resgate manual. A coluna e conhecida-mas-ignorada SOMENTE na
# definicao exata que o lote 8 cria (INTEGER NOT NULL DEFAULT 0, ultima
# coluna de tasks, nao PK/gerada/oculta, sem UNIQUE/indice/FK/CHECK
# sobre ela; trigger/view ja sao recusados como objeto desconhecido).
# Qualquer divergencia recusa fail-closed antes de mutar, como coluna
# desconhecida qualquer; claim_generation em outra tabela tambem. O
# codigo do lote 7 nunca le nem escreve a coluna: valores gravados
# pelo lote 8 sao preservados, tarefa nova nasce com o DEFAULT 0 e o
# claim antigo NAO incrementa a geracao (perda semantica do periodo de
# rollback: o fencing so volta a avancar no roll-forward). A
# tolerancia so ajuda se adotada junto do lote 7, antes de o lote 8
# migrar o banco; banco ja recusado exige atualizar o codigo.
# Lote 8: claim_generation virou coluna esperada de tasks; a
# tolerancia de rollback do lote 7 encerra aqui (senao a ordem
# esperada recusa todo banco migrado). A validacao exata da
# definicao continua em _validate_tolerated_future_column.
_TOLERATED_FUTURE_COLUMNS = {}


class ApprovalUnavailableError(ValueError):
    """Aprovacao nao consumivel: ja consumida/decidida ou expirada.

    Subclasse de ValueError p/ compatibilidade; permite ao chamador
    distinguir indisponibilidade legitima (pedir outra) de linha
    gravada invalida ou erro de programacao, que seguem ValueError
    comum e nao devem virar pedido novo em silencio.
    """


class TaskOwnershipLostError(ValueError):
    """Worker perdeu a tentativa (recover + novo claim) antes de concluir.

    Subclasse de ValueError p/ compatibilidade; permite ao orquestrador
    distinguir "outro worker e dono agora" de erro de programacao e nao
    sobrescrever a tentativa nova com resultado/falha da antiga (sonda
    workers 2026-12-30 d1/d3).
    """


# Contencao (residual do relatorio 0157, sonda backup-residuais
# 2026-12-31): busy_timeout padrao de 10 s serializa migracao/claim
# concorrentes, mas contencao alem disso vazava OperationalError cru
# ("database is locked"), sem tipo proprio nem orientacao. O limite
# segue 10 s por padrao (documentado, nao infinito: travar para sempre
# esconderia worker morto segurando a trava) e e injetavel por Store
# p/ teste/operacao; esgotado, vira StoreBusyError.
BUSY_TIMEOUT_MS = 10_000
BUSY_TIMEOUT_MAX_MS = 600_000
# Temporario de backup orfao (crash/kill no meio: o finally nao roda):
# nome marcado com o pid dono; limpeza oportunista no proximo
# backup_to no mesmo diretorio so recolhe marcado com pid morto E
# mtime velho, ou legado sem marca bem mais velho. Temporario de
# execucao viva (pid vivo, inclusive o proprio) nunca e apagado,
# mesmo com mtime envelhecido (sonda: glob ingenuo matava o backup).
BACKUP_TMP_ORPHAN_MIN_AGE_SECONDS = 3600
BACKUP_TMP_LEGACY_MIN_AGE_SECONDS = 24 * 3600
_BACKUP_TMP_RE = re.compile(
    r"^\.fabrica-(?:backup|restore)-(?:(?P<pid>[0-9]{1,10})-)?"
    r"(?P<token>[0-9a-f]{16})\.tmp(?P<sidecar>-wal|-shm|-journal)?$")


class StoreBusyError(sqlite3.OperationalError):
    """Trava do banco segurada alem do busy_timeout (padrao 10 s).

    Subclasse de OperationalError p/ compatibilidade (CLI ja trata
    sqlite3.Error com rc=2; orquestrador nao confunde com ValueError
    de dado recusado). Transitorio: a operacao nao foi commitada por
    esta chamada; tentar de novo depois que a outra terminar. A
    mensagem nao ecoa caminho nem dado gravado.
    """


class StoreThreadError(sqlite3.ProgrammingError):
    """Store usado fora da thread/processo que o criou.

    Contrato explicito: um Store por thread/processo, fechado na
    thread dona, nunca compartilhado nem usado apos fork (crie outro
    no filho/worker). Subclasse de ProgrammingError p/ compatibilidade
    com quem ja capturava o erro cru do sqlite3, mas com mensagem
    clara e falha antes de tocar o banco (nada gravado).
    """


def _is_locked(exc: sqlite3.OperationalError) -> bool:
    code = getattr(exc, "sqlite_errorcode", None)
    if isinstance(code, int) and code & 0xFF in (5, 6):  # BUSY/LOCKED
        return True
    message = str(exc).lower()
    return "locked" in message or "busy" in message


def _busy_error(busy_timeout_ms: int) -> StoreBusyError:
    return StoreBusyError(
        "banco ocupado: outra conexao segurou a trava alem de "
        f"busy_timeout={busy_timeout_ms} ms; operacao nao commitada "
        "por esta chamada - tente de novo depois que a outra "
        "operacao terminar (um Store por thread/processo)")


class _StoreCursor(sqlite3.Cursor):
    """Cursor que aplica o contrato do Store (dono + busy tipado),
    inclusive no fetch, onde SELECT sob trava exclusiva pode falhar."""

    def _guarded(self, fn, *args, **kwargs):
        connection = self.connection
        connection._check_owner()
        try:
            return fn(*args, **kwargs)
        except sqlite3.OperationalError as exc:
            connection._raise_busy(exc)

    def execute(self, sql, parameters=(), /):
        return self._guarded(super().execute, sql, parameters)

    def executemany(self, sql, seq_of_parameters, /):
        return self._guarded(super().executemany, sql, seq_of_parameters)

    def executescript(self, sql_script, /):
        return self._guarded(super().executescript, sql_script)

    def fetchone(self):
        return self._guarded(super().fetchone)

    def fetchmany(self, size=None):
        if size is None:
            return self._guarded(super().fetchmany)
        return self._guarded(super().fetchmany, size)

    def fetchall(self):
        return self._guarded(super().fetchall)

    def __next__(self):
        return self._guarded(super().__next__)


class _StoreConnection(sqlite3.Connection):
    """Conexao do Store: dona e a thread/processo que a criou.

    check_same_thread=False no connect p/ a checagem ser nossa e
    falhar com StoreThreadError claro antes de qualquer SQL, em vez
    do ProgrammingError cru do sqlite3 (sonda backup-residuais).
    Dono comparado por identidade do objeto Thread (ident reutilizado
    apos a dona morrer nao libera o Store) e por pid (fork nao herda
    o Store). Toda operacao tambem traduz trava esgotada p/
    StoreBusyError. Acesso direto a store.db segue o mesmo contrato.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._owner_thread = threading.current_thread()
        self._owner_pid = os.getpid()
        self.busy_timeout_ms = BUSY_TIMEOUT_MS

    def _check_owner(self) -> None:
        if os.getpid() != self._owner_pid or \
                threading.current_thread() is not self._owner_thread:
            raise StoreThreadError(
                "Store pertence a outra thread/processo: crie um Store "
                "por thread/processo e feche-o na thread que o criou "
                "(conexao SQLite nao e compartilhavel)")

    def _raise_busy(self, exc: sqlite3.OperationalError):
        if _is_locked(exc):
            raise _busy_error(self.busy_timeout_ms) from exc
        raise exc

    def _guarded(self, fn, *args, **kwargs):
        self._check_owner()
        try:
            return fn(*args, **kwargs)
        except sqlite3.OperationalError as exc:
            self._raise_busy(exc)

    @property
    def in_transaction(self) -> bool:
        self._check_owner()
        return super().in_transaction

    def cursor(self, factory=None):
        self._check_owner()
        return super().cursor(factory or _StoreCursor)

    def execute(self, sql, parameters=(), /):
        return self.cursor().execute(sql, parameters)

    def executemany(self, sql, seq_of_parameters, /):
        return self.cursor().executemany(sql, seq_of_parameters)

    def executescript(self, sql_script, /):
        return self.cursor().executescript(sql_script)

    def commit(self):
        return self._guarded(super().commit)

    def rollback(self):
        return self._guarded(super().rollback)

    def backup(self, target, **kwargs):
        return self._guarded(super().backup, target, **kwargs)

    def close(self):
        self._check_owner()
        return super().close()

    def __enter__(self):
        self._check_owner()
        return super().__enter__()

    def __exit__(self, exc_type, exc_value, traceback):
        return self._guarded(
            super().__exit__, exc_type, exc_value, traceback)


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return True  # marca invalida: conservador, nao apaga
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True  # PermissionError etc.: existe ou nao da p/ saber
    return True


def _cleanup_orphan_backup_tmps(directory: Path, *,
                                now: float | None = None) -> int:
    """Recolhe temporarios de backup orfaos; devolve quantos removeu.

    Criterio (todos, por grupo principal+sidecars -wal/-shm/-journal):
    nome exato .fabrica-backup-[pid-]<token>.tmp, arquivo regular via
    lstat (symlink/diretorio nunca tocado), e idade minima do mtime:
    marcado exige pid dono morto (nunca o proprio, nunca vivo) e
    >=1 h; legado sem pid exige >=24 h. mtime no futuro nao recolhe.
    Best-effort: erro de leitura/remocao ignora o item e nunca falha
    o backup que chamou. Limites: pid e do mesmo host (diretorio
    compartilhado entre maquinas pode proteger orfao alheio ou, se o
    pid coincidir com processo morto local e passar da idade,
    recolher temporario de outra maquina); entre lstat e unlink o
    nome imprevisivel (token 64 bits) e a guarda contra troca.
    """
    now = time.time() if now is None else now
    try:
        entries = list(Path(directory).iterdir())
    except OSError:
        return 0
    groups: dict[tuple[str | None, str], list[tuple[Path, bool]]] = {}
    for entry in entries:
        match = _BACKUP_TMP_RE.match(entry.name)
        if match:
            groups.setdefault(
                (match.group("pid"), match.group("token")), []).append(
                    (entry, match.group("sidecar") is None))
    removed = 0
    for (pid_text, _token), items in groups.items():
        if pid_text is not None:
            pid = int(pid_text)
            if pid == os.getpid() or _pid_alive(pid):
                continue
            min_age = BACKUP_TMP_ORPHAN_MIN_AGE_SECONDS
        else:
            min_age = BACKUP_TMP_LEGACY_MIN_AGE_SECONDS
        # Idade vale p/ todo o grupo: sidecar jovem = atividade
        # recente, nao recolhe nada do grupo.
        stats = []
        for path, _is_main in items:
            try:
                info = path.lstat()
            except OSError:
                stats = None
                break
            if not stat.S_ISREG(info.st_mode) \
                    or now - info.st_mtime < min_age:
                stats = None
                break
            stats.append(path)
        if not stats:
            continue
        for path in stats:
            try:
                path.unlink()
                removed += 1
            except OSError:
                continue
    return removed


class Store:
    """SQLite technical memory: queue, dependencies, recovery and audit log.

    Contrato de concorrencia: um Store por thread/processo (criado,
    usado e fechado na mesma thread; apos fork, crie outro), varios
    Stores/processos no mesmo banco serializam pela trava do SQLite
    com busy_timeout padrao de 10 s (BUSY_TIMEOUT_MS, injetavel);
    contencao alem disso levanta StoreBusyError p/ retry do chamador,
    e uso de outra thread levanta StoreThreadError antes de gravar.
    """

    def __init__(self, path: str | Path, *,
                 busy_timeout_ms: int = BUSY_TIMEOUT_MS):
        if isinstance(busy_timeout_ms, bool) \
                or not isinstance(busy_timeout_ms, int) \
                or not 0 <= busy_timeout_ms <= BUSY_TIMEOUT_MAX_MS:
            raise ValueError(
                "busy_timeout_ms deve ser inteiro entre 0 e "
                f"{BUSY_TIMEOUT_MAX_MS}")
        self.busy_timeout_ms = busy_timeout_ms
        self.path = Path(path)
        if self.path.is_symlink():
            # Alvo oculto nao e restauracao valida (mesma guarda do
            # dashboard --output): aponte p/ o arquivo real do backup.
            raise ValueError(
                "banco não pode ser symlink; use o caminho real do arquivo")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # timeout/busy_timeout: claim concorrente espera a trava em vez de
        # falhar com "database is locked" ou reivindicar a mesma tarefa;
        # esgotado o limite, _StoreConnection traduz p/ StoreBusyError.
        self.db = sqlite3.connect(
            self.path, timeout=busy_timeout_ms / 1000,
            check_same_thread=False, factory=_StoreConnection)
        self.db.busy_timeout_ms = busy_timeout_ms
        try:
            self._init_schema()
        except BaseException:
            self.db.close()  # nao vazar conexao de banco invalido
            raise

    def _index_shape_ok(self, name: str, table: str) -> bool:
        """Indice so e conhecido na forma exata esperada.

        Antes bastava sql NULL (autoindex de qualquer UNIQUE, ex.:
        claim_generation UNIQUE quebrava claim/create) ou nome
        permitido em qualquer coluna (indice nao-unico com nome
        fabrica_tasks_idempotency_key sobre claim_generation abria
        SEM o unico de idempotency_key: o CREATE IF NOT EXISTS da
        migracao virava no-op e o retorno era ignorado). Formas
        legitimas: autoindex de PK, autoindex UNIQUE de
        idempotency_key (tasks/reports) e os indices nomeados de
        migracao, unicos e nao-parciais sobre idempotency_key.
        """
        info = None
        for row in self.db.execute(
                "SELECT name,\"unique\",origin,partial FROM "
                "pragma_index_list(?)", (table,)):
            if row[0] == name:
                info = row
        if info is None or info[3]:  # parcial nunca e o esperado
            return False
        # Collation/direcao da chave (sondas ddl-residual e indices):
        # indice unico nomeado sobre idempotency_key COLLATE NOCASE
        # passava na forma e tornava a unicidade case-insensitive
        # ('ABC' bloqueava 'abc' com IntegrityError cru); DESC em
        # unico nomeado/autoindex/PK tambem passava (scan por indice
        # invertido, schema divergente do esperado). Chave esperada
        # e coluna real (cid>=0; expressao tem cid=-2), ASC e
        # collation BINARY, que sao os padroes implicitos.
        if any(r[1] < 0 or r[2] is None or r[3]
               or (r[4] and r[4].upper() != "BINARY")
               for r in self.db.execute(
                   "SELECT seqno,cid,name,\"desc\",coll,\"key\" FROM "
                   "pragma_index_xinfo(?)", (name,)) if r[5]):
            return False
        columns = [r[0] for r in self.db.execute(
            "SELECT name FROM pragma_index_info(?)", (name,))]
        if info[2] == "pk":
            pk_columns = [e[0] for e in sorted(
                (e for e in _EXPECTED_COLUMNS[table] if e[2]),
                key=lambda e: e[2])]
            return columns == pk_columns
        if columns != ["idempotency_key"] or not info[1]:
            return False
        if info[2] == "u":
            return table in ("tasks", "reports")
        return info[2] == "c" \
            and _ALLOWED_INDEXES.get(name) == table

    def _validate_existing(self) -> tuple[int, int]:
        """Recusa copia parcial/estrangeira/corrompida antes de mutar.

        Devolve (user_version, application_id) p/ carimbo pos-migracao.
        Nomes de objetos/colunas gravados nunca sao ecoados (podem ser
        texto colado); so nomes do schema esperado aparecem no erro.
        """
        objects = self.db.execute(
            "SELECT type,name,tbl_name,sql FROM sqlite_master").fetchall()
        table_sql = {name: sql or "" for obj_type, name, _, sql in objects
                     if obj_type == "table"}
        for obj_type, name, tbl_name, sql in objects:
            if obj_type == "table" and name in (
                    *_EXPECTED_COLUMNS, "sqlite_sequence") \
                    and _master_sql_header_ok(
                        sql, obj_type, name, tbl_name):
                continue
            # Autoindex legitimo tem sql NULL; indice nomeado tem o
            # cabecalho CREATE UNIQUE INDEX nome ON tabela(.
            if obj_type == "index" and tbl_name in _EXPECTED_COLUMNS \
                    and (sql is None if name.startswith(
                        "sqlite_autoindex_") else
                        _master_sql_header_ok(
                            sql, obj_type, name, tbl_name)) \
                    and self._index_shape_ok(name, tbl_name):
                continue
            raise sqlite3.DatabaseError(
                "banco com objeto de schema desconhecido "
                f"({obj_type}); restauração recusada, nada foi alterado")
        # sqlite_sequence so e conhecida na forma interna exata
        # (sonda sqlite-master): colunas x,y ou name/seq tipados
        # com NOT NULL/default abriam e o AUTOINCREMENT seguia
        # posicional, mas SELECT name,seq quebrava com
        # OperationalError cru e o sql divergia do que qualquer
        # caminho legitimo cria. Ausencia com tabela AUTOINCREMENT
        # presente ja recusa no integrity_check abaixo.
        if any(obj_type == "table" and name == "sqlite_sequence"
               for obj_type, name, _, _ in objects) and [
                tuple(r) for r in self.db.execute(
                    "SELECT * FROM pragma_table_xinfo(?)",
                    ("sqlite_sequence",))] != [
                        (0, "name", "", 0, None, 0, 0),
                        (1, "seq", "", 0, None, 0, 0)]:
            raise sqlite3.DatabaseError(
                "tabela sqlite_sequence com definicao divergente "
                "do schema; restauração recusada, nada foi alterado")
        # Inventario exato de indices (sonda indices): a forma
        # individual ok nao bastava -- unico de idempotency_key
        # duplicado (autoindex+named, ou os dois named de reports)
        # abria fora do schema que qualquer caminho legitimo cria.
        # Contagem por tabela presente: PK (projects/agents/deps)
        # exatamente 1; tasks/reports 0 ou 1 (0 e o legado que a
        # migracao completa criando o unico; duplicata preexistente
        # sem unico recusa em _validate_restored); events/approvals
        # 0. Tabela ausente nao pode ter indice orfao no master.
        present_tables = {name for obj_type, name, _, _ in objects
                          if obj_type == "table"
                          and name in _EXPECTED_COLUMNS}
        index_counts: dict[str, int] = {}
        for obj_type, _name, tbl_name, _sql in objects:
            if obj_type == "index":
                index_counts[tbl_name] = \
                    index_counts.get(tbl_name, 0) + 1
        for table in _EXPECTED_COLUMNS:
            if table not in present_tables:
                expected_counts = (0,)
            elif table in ("tasks", "reports"):
                expected_counts = (0, 1)
            elif table in ("events", "approvals"):
                expected_counts = (0,)
            else:
                expected_counts = (1,)
            if index_counts.get(table, 0) not in expected_counts:
                raise sqlite3.DatabaseError(
                    f"tabela {table} com inventário de índices "
                    "divergente do schema (duplicado/extra/ausente); "
                    "restauração recusada, nada foi alterado")
        user_version = self.db.execute(
            "PRAGMA user_version").fetchone()[0]
        application_id = self.db.execute(
            "PRAGMA application_id").fetchone()[0]
        if not 0 <= user_version <= SCHEMA_VERSION:
            raise sqlite3.DatabaseError(
                f"versão de schema desconhecida ({user_version}); "
                "banco de versão futura não é rebaixado em silêncio")
        if application_id not in (0, APPLICATION_ID):
            raise sqlite3.DatabaseError(
                "application_id de outro aplicativo; "
                "restauração recusada, nada foi alterado")
        verdict = [tuple(r) for r in self.db.execute(
            "PRAGMA integrity_check(10)")]
        if verdict != [("ok",)]:
            raise sqlite3.DatabaseError(
                "banco corrompido (integrity_check reprovou); "
                "restauração recusada, nada foi alterado")
        present = {name for obj_type, name, _, _ in objects
                   if obj_type == "table" and name in _EXPECTED_COLUMNS}
        for table in sorted(present):
            expected = _EXPECTED_COLUMNS[table]
            migratable = _MIGRATABLE_COLUMNS.get(table, set())
            # DDL fora do contrato (sonda migracao-geracao): CHECK
            # adulterado quebrava o claim so na escrita; WITHOUT
            # ROWID tira o alias de id; sem AUTOINCREMENT o id de
            # tarefa apagada e reutilizado e o token (id,attempts,
            # generation) pode colidir com o da tarefa nova.
            ddl = table_sql.get(table, "")
            # Palavra-chave so fora de literal/comentario/nome
            # citado (sonda recusa-ddl 2026-12-31); AUTOINCREMENT
            # so na posicao da gramatica (PRIMARY KEY [ASC|DESC]
            # [ON CONFLICT x] AUTOINCREMENT), nao palavra solta.
            keyword_ddl = _ddl_without_literals(
                ddl, unwrap_quoted=False)
            if re.search(r"\bCHECK\s*\(", keyword_ddl,
                         re.IGNORECASE) \
                    or re.search(r"\bWITHOUT\s+ROWID\b", keyword_ddl,
                                 re.IGNORECASE) \
                    or _ddl_clause_divergent(ddl) \
                    or (table in ("tasks", "events", "approvals",
                                  "reports")
                        and not re.search(
                            r"\bPRIMARY\s+KEY(?:\s+(?:ASC|DESC))?"
                            r"(?:\s+ON\s+CONFLICT\s+"
                            r"[A-Za-z_][A-Za-z0-9_]*)?"
                            r"\s+AUTOINCREMENT\b",
                            keyword_ddl, re.IGNORECASE)):
                raise sqlite3.DatabaseError(
                    f"tabela {table} com DDL divergente do schema "
                    "(CHECK/WITHOUT ROWID/sem AUTOINCREMENT/COLLATE/"
                    "MATCH/DEFERRABLE/ON CONFLICT/STRICT); "
                    "restauração recusada")
            # table_xinfo (nao table_info): coluna GENERATED nao
            # aparece em table_info, logo claim_generation gerada
            # parecia ausente/migravel e a migracao vazava
            # OperationalError cru de ADD COLUMN duplicada.
            # SELECT *: cid,name,type,notnull,dflt_value,pk,hidden
            # ("notnull" e palavra reservada no SELECT nomeado).
            rows = self.db.execute(
                "SELECT * FROM pragma_table_xinfo(?)",
                (table,)).fetchall()
            if any(r[6] for r in rows):
                raise sqlite3.DatabaseError(
                    f"tabela {table} com coluna gerada/oculta; "
                    "restauração recusada")
            actual = [(r[1], (r[2] or "").upper(), r[5]) for r in rows]
            defs = {r[1]: (r[3], r[4]) for r in rows}
            pk_columns = {name for name, _typ, pk in expected if pk}
            def _def_divergent(name, definition):
                # Coluna desconhecida e recusada logo abaixo; aqui so
                # definicao de coluna esperada presente (migravel
                # ausente segue migrando).
                if name not in definition:
                    return False
                exp_notnull, exp_dflt = definition[name]
                notnull, dflt = defs[name]
                return (_canonical_default(dflt)
                        != _canonical_default(exp_dflt)
                        or notnull < exp_notnull
                        or (notnull > exp_notnull
                            and name not in pk_columns))
            if any(_def_divergent(name, _EXPECTED_DEFS[table])
                   for name in defs):
                raise sqlite3.DatabaseError(
                    f"tabela {table} com NOT NULL/default de coluna "
                    "divergente do schema; restauração recusada")
            # FK exatas (sonda ddl-residual; subsume a antiga recusa
            # de FK sobre claim_generation): ausente/extra/composta/
            # destino ou coluna errada/acao divergente recusa antes
            # de mutar, sem esperar foreign_key_check (que com
            # destino sem unico vazava OperationalError cru de
            # "foreign key mismatch" na abertura).
            grouped: dict[int, list] = {}
            for row in self.db.execute(
                    "SELECT id,seq,\"table\",\"from\",\"to\",on_update,"
                    "on_delete,match FROM pragma_foreign_key_list(?)",
                    (table,)):
                grouped.setdefault(row[0], []).append(row)
            actual_fks = set()
            fk_divergent = False
            # fk_rows, nao rows: rows e o xinfo da tabela e ainda e
            # usado abaixo (validacao da coluna tolerada); reusar o
            # nome sobrescrevia o xinfo com as linhas de FK e recusava
            # todo banco com FK (interacao lote 9 x tolerancia lote 7/8).
            for fk_rows in grouped.values():
                fk_rows.sort(key=lambda r: r[1])
                dest = (fk_rows[0][2] or "").lower()
                dest_pk = [e[0] for e in sorted(
                    (e for e in _EXPECTED_COLUMNS.get(dest, ())
                     if e[2]), key=lambda e: e[2])]
                actual_fks.add((
                    tuple((r[3] or "").lower() for r in fk_rows), dest,
                    tuple((r[4] or (dest_pk[r[1]]
                                      if r[1] < len(dest_pk)
                                      else "")).lower()
                          for r in fk_rows)))
                if any((r[5] or "").upper() != "NO ACTION"
                       or (r[6] or "").upper() != "NO ACTION"
                       or (r[7] or "NONE").upper()
                       not in ("NONE", "SIMPLE") for r in fk_rows):
                    fk_divergent = True
            if fk_divergent or actual_fks != _EXPECTED_FKS.get(
                    table, set()):
                raise sqlite3.DatabaseError(
                    f"tabela {table} com FK divergente do schema "
                    "(ausente/extra/destino/acao); "
                    "restauração recusada")
            names = [name for name, _, _ in actual]
            tolerated = _TOLERATED_FUTURE_COLUMNS.get(table, set())
            if len(set(names)) != len(names) or any(
                    name not in {e[0] for e in expected} | tolerated
                    for name in names) \
                    or {e[0] for e in expected} - set(names) - migratable:
                raise sqlite3.DatabaseError(
                    f"tabela {table} com colunas desconhecidas ou "
                    "faltantes não migáveis; restauração recusada")
            by_name = {name: (typ, pk) for name, typ, pk in actual}
            if any(by_name[name] != (typ, pk)
                   for name, typ, pk in expected if name in by_name):
                raise sqlite3.DatabaseError(
                    f"tabela {table} com tipo/PK divergente do schema; "
                    "restauração recusada")
            # Coluna futura tolerada: definicao exata conferida a
            # parte (notnull/default/gerada/indice/FK/CHECK), sem
            # afrouxar nenhuma outra recusa. table_info esconde
            # coluna gerada, logo a presenca vem de table_xinfo.
            if table in _TOLERATED_FUTURE_COLUMNS or "claim_generation" in {
                    r[0] for r in self.db.execute(
                        "SELECT name FROM pragma_table_xinfo(?)",
                        (table,))}:
                self._validate_tolerated_future_column(
                    table, rows, objects)
            # Ordem das nao-migraveis e contrato (INSERT posicional em
            # projects/agents/task_dependencies); migraveis podem vir
            # na posicao nova ou anexadas pela migracao antiga. A
            # coluna futura tolerada fica fora da ordem esperada (a
            # posicao dela, ultima, e conferida na validacao acima).
            effective = [n for n in names if n not in tolerated]
            if [n for n in effective if n not in migratable] != [
                    e[0] for e in expected if e[0] not in migratable] \
                    or [n for n in effective if n in migratable] != [
                        e[0] for e in expected
                        if e[0] in migratable and e[0] in by_name]:
                raise sqlite3.DatabaseError(
                    f"tabela {table} com ordem de colunas divergente; "
                    "restauração recusada")
        missing = sorted(set(_EXPECTED_COLUMNS) - present)
        if missing and any(
                self.db.execute(
                    f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                for table in sorted(present)):
            # Parcial com dados: recriar a tabela que falta vazia
            # apagava dependencias/aprovacoes/relatorios em silencio.
            # Banco antigo legitimo vazio (fixture de migracao) segue.
            raise sqlite3.DatabaseError(
                "restauração parcial: faltam tabelas "
                f"({', '.join(missing)}) com dados nas demais; "
                "recusada em vez de recriar vazia")
        return user_version, application_id

    def _validate_tolerated_future_column(self, table, rows, objects):
        """Definicao exata de tasks.claim_generation; divergencia recusa.

        rows e o pragma_table_xinfo da tabela (cid, nome, tipo, notnull,
        default, pk, hidden); a presenca e o hidden vem de table_xinfo, logo a
        presenca e o hidden vem de table_xinfo; UNIQUE/indice (inclusive
        autoindex de UNIQUE inline, sem sql) e FK sobre a coluna nao
        aparecem na definicao e sao conferidos a parte, nos dois
        sentidos. CHECK e detectado de forma conservadora no sql da
        tabela: o DDL legitimo do lote 8 nao tem CHECK, e CHECK de
        outra coluna junto da coluna futura tambem recusa
        (fail-closed). So o dflt_value exato "0" que o lote 8 grava e
        tolerado: 00, +0 e 0.0 recusam; DEFAULT (0) e normalizado pelo
        proprio SQLite para "0" e e indistinguivel do legitimo.
        Os valores gravados nao sao inspecionados (este codigo nao le
        a coluna; quem le e o lote 8 no roll-forward).
        """
        def refuse():
            raise sqlite3.DatabaseError(
                f"tabela {table} com claim_generation divergente da "
                "definição tolerada; restauração recusada")

        xinfo = {r[0]: r[1] for r in self.db.execute(
            "SELECT name,hidden FROM pragma_table_xinfo(?)", (table,))}
        if "claim_generation" not in xinfo:
            return
        if table != "tasks":
            refuse()
        info = {r[1]: r for r in rows}
        row = info.get("claim_generation")
        # next_attempt_at ausente com claim_generation presente nao e
        # banco do lote 8 (ele adiciona next_attempt_at antes da
        # geracao); aceitar faria a migracao anexar next_attempt_at
        # depois da geracao e a proxima abertura recusaria a posicao.
        if xinfo["claim_generation"] != 0 or row is None \
                or "next_attempt_at" not in info \
                or (row[2] or "").upper() != "INTEGER" or row[5] != 0 \
                or row[3] != 1 or row[4] != "0" \
                or rows[-1][1] != "claim_generation":
            refuse()
        sql = next((s for obj_type, name, _, s in objects
                    if obj_type == "table" and name == table), "") or ""
        # Lote 11 (etapa 23): CHECK so fora de literal/comentario/
        # nome citado, como no caminho principal; a busca crua
        # recusava comentario legitimo citando check (fail-closed
        # indevido). CHECK real continua recusando.
        if re.search(r"\bcheck\b",
                     _ddl_without_literals(sql, unwrap_quoted=False),
                     re.IGNORECASE):
            refuse()
        for (index_name,) in self.db.execute(
                "SELECT name FROM pragma_index_list(?)", (table,)):
            columns = [r[0] for r in self.db.execute(
                "SELECT name FROM pragma_index_xinfo(?)", (index_name,))]
            index_sql = next((s for obj_type, name, _, s in objects
                              if obj_type == "index"
                              and name == index_name), None)
            if "claim_generation" in columns or (
                    index_sql and "claim_generation" in index_sql):
                refuse()
        present = {name for obj_type, name, _, _ in objects
                   if obj_type == "table"}
        for other in sorted(set(_EXPECTED_COLUMNS) & present):
            for fk in self.db.execute(
                    "SELECT \"table\",\"from\",\"to\" "
                    "FROM pragma_foreign_key_list(?)", (other,)):
                if (other == table and fk[1] == "claim_generation") \
                        or (fk[0] == table
                            and fk[2] == "claim_generation"):
                    refuse()

    def _validate_restored(self, create_indexes: bool = True) -> bool:
        """FK/orfaos e indices unicos; devolve se os indices existem.

        create_indexes=False e o modo leitura do snapshot de banco
        atual: indice ausente nao e criado ali, so sinaliza que a
        abertura precisa do caminho de migracao sob trava.
        """
        def has_unique(table: str) -> bool:
            # Forma exata tambem aqui (sonda indices): unico DESC/
            # expressao/parcial nao conta como o unico esperado,
            # mesmo que _validate_existing ja o tenha recusado.
            return any(
                row[1] and not row[2]
                and self._index_shape_ok(row[0], table)
                and [r[0] for r in self.db.execute(
                    "SELECT name FROM pragma_index_info(?)",
                    (row[0],))] == ["idempotency_key"]
                for row in self.db.execute(
                    "SELECT name,\"unique\",partial FROM "
                    "pragma_index_list(?)", (table,)))

        indexes_ok = True
        for table in ("tasks", "reports"):
            if not has_unique(table):
                indexes_ok = False
                if not create_indexes:
                    continue
                try:
                    self.db.execute(
                        f"CREATE UNIQUE INDEX IF NOT EXISTS "
                        f"fabrica_{table}_idempotency_key "
                        f"ON {table}(idempotency_key)")
                except sqlite3.IntegrityError as exc:
                    raise sqlite3.DatabaseError(
                        f"{table} com idempotency_key duplicada sem "
                        "índice único; restauração recusada") from exc
                # IF NOT EXISTS com nome ocupado por indice errado
                # era no-op silencioso e a abertura seguia sem o
                # unico (sonda migracao-geracao E3): conferir o
                # resultado, nao o comando.
                if not has_unique(table):
                    raise sqlite3.DatabaseError(
                        f"{table} sem índice único de idempotency_key "
                        "após a migração; restauração recusada")
        violations = {r[0] for r in self.db.execute(
            "PRAGMA foreign_key_check")} & set(_EXPECTED_COLUMNS)
        orphans = []
        for label, query in (
                ("approvals->tasks",
                 "SELECT COUNT(*) FROM approvals a LEFT JOIN tasks t "
                 "ON t.id=a.task_id WHERE t.id IS NULL"),
                ("reports->projects",
                 "SELECT COUNT(*) FROM reports r LEFT JOIN projects p "
                 "ON p.id=r.project_id WHERE p.id IS NULL"),
                ("events->tasks",
                 "SELECT COUNT(*) FROM events e LEFT JOIN tasks t "
                 "ON t.id=e.task_id WHERE e.task_id IS NOT NULL "
                 "AND t.id IS NULL")):
            if self.db.execute(query).fetchone()[0]:
                orphans.append(label)
        if violations or orphans:
            raise sqlite3.DatabaseError(
                "banco com referências órfãs "
                f"({', '.join(sorted(violations) + orphans)}); "
                "restauração recusada")
        return indexes_ok

    def _agents_seeded(self) -> bool:
        desired = [(a.id, a.name, a.responsibility,
                    json.dumps(a.capabilities)) for a in AGENTS]
        existing = {r[0]: tuple(r) for r in self.db.execute(
            "SELECT id,name,responsibility,capabilities FROM agents")}
        return all(existing.get(row[0]) == row for row in desired)

    def _init_schema(self) -> None:
        # Concorrencia (sonda backup-concorrencia 2026-12-31): validar
        # e migrar em comandos soltos abria janela p/ outro processo
        # inserir trigger/orfao entre a validacao e o carimbo (banco
        # antigo abria carimbado com o intruso) e duas aberturas de
        # banco antigo colidiam (database is locked). Banco atual e
        # validado num snapshot de leitura unico, sem trava de escrita
        # (abre sob tx longa de outro processo, estado coerente);
        # qualquer escrita necessaria vai p/ migracao sob
        # BEGIN IMMEDIATE com revalidacao dentro da trava e rollback
        # total na recusa. Snapshot coerente != autenticidade: escrita
        # posterior a abertura segue fora do alcance da validacao.
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute(f"PRAGMA busy_timeout={self.busy_timeout_ms}")
        if self._open_current_snapshot():
            return
        self._migrate_under_lock()

    def _open_current_snapshot(self) -> bool:
        """True se o banco ja esta atual e valido, sem escrever nada."""
        self.db.execute("BEGIN")
        try:
            user_version, application_id = self._validate_existing()
            tables = {r[0] for r in self.db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            current = user_version == SCHEMA_VERSION \
                and application_id == APPLICATION_ID \
                and set(_EXPECTED_COLUMNS) <= tables
            if current:
                for table, migratable in _MIGRATABLE_COLUMNS.items():
                    columns = {r[1] for r in self.db.execute(
                        f"PRAGMA table_info({table})")}
                    if migratable - columns:
                        current = False
                        break
            if current and not self._validate_restored(
                    create_indexes=False):
                current = False
            if current and not self._agents_seeded():
                current = False
            if current and self.db.execute(
                    "PRAGMA journal_mode").fetchone()[0] != "wal":
                current = False
        except BaseException:
            if self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise
        # COMMIT encerra o snapshot de leitura; nada foi escrito.
        self.db.execute("COMMIT" if current else "ROLLBACK")
        return current

    def _migrate_under_lock(self) -> None:
        self.db.execute("BEGIN IMMEDIATE")
        try:
            user_version, application_id = self._validate_existing()
            # executescript commitaria a transacao implicito e soltaria
            # a trava no meio da migracao: executar comando a comando.
            statement = ""
            for line in SCHEMA.splitlines(keepends=True):
                statement += line
                if sqlite3.complete_statement(statement):
                    self.db.execute(statement)
                    statement = ""
            # Migração de bancos antigos (sem next_attempt_at).
            columns = {r[1] for r in self.db.execute("PRAGMA table_info(tasks)")}
            if "next_attempt_at" not in columns:
                self.db.execute("ALTER TABLE tasks ADD COLUMN next_attempt_at TEXT")
            if "claim_generation" not in columns:
                # Fencing monotono (sonda contencao-multiprocesso):
                # banco anterior migra com geracao 0; proximo claim = 1.
                self.db.execute(
                    "ALTER TABLE tasks ADD COLUMN claim_generation "
                    "INTEGER NOT NULL DEFAULT 0")
            # Migração approvals (bancos Fase 1 sem colunas de decisão).
            acols = {r[1] for r in self.db.execute("PRAGMA table_info(approvals)")}
            for name, ddl in {"payload_hash":"TEXT NOT NULL DEFAULT ''",
                              "decided_by":"TEXT NOT NULL DEFAULT ''",
                              "reason":"TEXT NOT NULL DEFAULT ''",
                              "retry_count":"INTEGER NOT NULL DEFAULT 0",
                              "expires_at":"TEXT"}.items():
                if name not in acols:
                    self.db.execute(f"ALTER TABLE approvals ADD COLUMN {name} {ddl}")
            # Migração reports (bancos sem chave idempotente do relatório).
            rcols = {r[1] for r in self.db.execute("PRAGMA table_info(reports)")}
            if "idempotency_key" not in rcols:
                self.db.execute(
                    "ALTER TABLE reports ADD COLUMN idempotency_key TEXT")
                self.db.execute(
                    "CREATE UNIQUE INDEX IF NOT EXISTS reports_idempotency_key "
                    "ON reports(idempotency_key)")
            self.seed_agents()
            self._validate_restored()
            if user_version == 0:
                self.db.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
            if application_id == 0:
                self.db.execute(f"PRAGMA application_id={APPLICATION_ID}")
        except BaseException:
            if self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise
        self.db.execute("COMMIT")
        # journal_mode nao muda dentro de transacao; apos o commit, se
        # outro processo impedir a troca, a proxima abertura tenta de
        # novo pelo caminho de migracao (banco segue valido).
        self.db.execute("PRAGMA journal_mode=WAL")

    def backup_to(self, destination: str | Path) -> Path:
        """Snapshot consistente (inclui WAL) p/ destino novo, modo 0600.

        Copiar so o arquivo principal perde transacoes que vivem no
        -wal; a API sqlite3 copia o estado commitado inteiro, com
        complete/motivos/invalidos exatamente como gravados (backup
        preserva evidencia, nao a limpa nem a autentica). Destino
        existente/symlink/mesmo arquivo/sidecar e recusado sem tocar
        em nada. O snapshot e gravado num temporario imprevisivel no
        mesmo diretorio (O_EXCL 0600), verificado e fsyncado, e so
        entao ligado ao destino por hardlink atomico sem sobrescrever
        (exige hardlink no mesmo filesystem do destino; sem ele,
        OSError e temporario removido, sem fallback parcial): destino
        parcial nunca fica visivel no caminho final, troca do destino
        por symlink durante a copia nao desvia a escrita p/ a vitima,
        e dois backups p/ o mesmo destino tem um vencedor so. Falha
        apaga so o temporario criado aqui; crash/kill no meio pode
        deixar o temporario marcado com o pid
        (.fabrica-backup-<pid>-<token>.tmp, banco completo ou parcial
        conforme o ponto da queda - so o nome o distingue de backup
        valido, nunca restaure dele sem validar), recolhido pela
        limpeza oportunista de um backup_to futuro no mesmo diretorio
        quando o pid estiver morto e o mtime passar de 1 h (legado
        sem pid: 24 h); temporario de execucao viva nunca e apagado.
        Restaurar = apontar --db p/ a copia; a abertura valida.
        Snapshot consistente nao e autenticidade.
        """
        if not isinstance(destination, (str, Path)) \
                or not str(destination).strip():
            raise ValueError("backup: destino vazio")
        dest = Path(destination)
        if dest.name in ("", ".", "..") or dest.name.endswith(
                ("-wal", "-shm", "-journal")):
            raise ValueError("backup: nome de destino inválido")
        if self.db.in_transaction:
            raise ValueError(
                "backup dentro de transação aberta recusado; "
                "commite ou reverta antes")
        if dest.is_symlink() or dest.exists():
            raise ValueError(
                "backup: destino já existe ou é symlink; "
                "backup nunca sobrescreve")
        if dest.resolve() == self.path.resolve():
            raise ValueError("backup: destino é o próprio banco")
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.is_symlink() or dest.exists():
            raise ValueError(
                "backup: destino já existe ou é symlink; "
                "backup nunca sobrescreve")
        # Recolhe orfaos de crashes anteriores neste diretorio (so
        # marcados/velhos, nunca de execucao viva; best-effort).
        _cleanup_orphan_backup_tmps(dest.parent)
        tmp = dest.parent / (f".fabrica-backup-{os.getpid()}-"
                             f"{secrets.token_hex(8)}.tmp")
        fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            os.close(fd)
            backup_db = sqlite3.connect(
                tmp, timeout=self.busy_timeout_ms / 1000)
            try:
                self.db.backup(backup_db)
                verdict = [tuple(r) for r in backup_db.execute(
                    "PRAGMA integrity_check(10)")]
                version = backup_db.execute(
                    "PRAGMA user_version").fetchone()[0]
                if verdict != [("ok",)] or version != SCHEMA_VERSION:
                    raise sqlite3.DatabaseError(
                        "backup gerado não passou na verificação "
                        "(integridade/versão); destino removido")
            except StoreBusyError:
                raise
            except sqlite3.OperationalError as exc:
                if _is_locked(exc):
                    raise _busy_error(self.busy_timeout_ms) from exc
                raise
            finally:
                backup_db.close()
            fd = os.open(tmp, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            try:
                dest.hardlink_to(tmp)
            except FileExistsError as exc:
                raise ValueError(
                    "backup: destino já existe ou é symlink; "
                    "backup nunca sobrescreve") from exc
        finally:
            # So o temporario criado aqui; apos o hardlink, remover o
            # nome temporario mantem o destino completo (mesmo inode).
            tmp.unlink(missing_ok=True)
        return dest

    @staticmethod
    def restore_backup(source: str | Path, destination: str | Path, *,
                       expected_sha256: str | None = None) -> dict:
        """Restaura um backup p/ caminho NOVO, sem tocar o original.

        Copiar o backup por cima de um .db existente deixando o -wal
        velho ao lado ressuscita em silencio dados pos-backup (sonda
        restauracao-interrupcao 2026-12-31). Por isso: destino
        existente/symlink ou com sidecar (-wal/-shm/-journal) ao lado
        e recusado sem tocar em nada; backup com sidecar tambem e
        recusado (estado pode viver no WAL: gere um backup_to e
        restaure so o arquivo principal). A copia vai p/ temporario
        marcado no mesmo diretorio (O_EXCL 0600), com sha256
        conferido (e comparado a expected_sha256 se dado),
        integrity_check e abertura completa do Store no temporario
        (migra/valida conteudo antes do nome final existir); so
        entao hardlink atomico sem sobrescrever + fsync do diretorio.
        Kill no meio deixa no maximo o temporario marcado (recolhido
        pela limpeza oportunista: pid morto + mtime >1 h), nunca um
        destino parcial confundivel com restauracao concluida. O
        backup de origem e aberto so p/ leitura de bytes (nunca via
        SQLite, que poderia recuperar/alterar sidecars) e nao muda.
        Restauracao valida nao e autenticidade do backup.
        """
        for label, value in (("backup", source), ("destino", destination)):
            if not isinstance(value, (str, Path)) \
                    or not str(value).strip():
                raise ValueError(f"restore: {label} vazio")
        src, dest = Path(source), Path(destination)
        for label, path in (("backup", src), ("destino", dest)):
            if path.name in ("", ".", "..") or path.name.endswith(
                    ("-wal", "-shm", "-journal")):
                raise ValueError(f"restore: nome de {label} inválido")
        if expected_sha256 is not None and not re.fullmatch(
                r"[0-9a-f]{64}", expected_sha256):
            raise ValueError("restore: sha256 esperado inválido")
        if src.is_symlink() or not src.is_file() \
                or src.stat().st_size == 0:
            raise ValueError(
                "restore: backup ausente, vazio ou symlink")
        for suffix in ("-wal", "-shm", "-journal"):
            if Path(str(src) + suffix).exists() or \
                    Path(str(src) + suffix).is_symlink():
                raise ValueError(
                    "restore: backup com sidecar ao lado recusado; "
                    "estado pode estar no WAL - gere um snapshot com "
                    "backup e restaure só o arquivo principal")
        if dest.is_symlink() or dest.exists():
            raise ValueError(
                "restore: destino já existe ou é symlink; restaure "
                "p/ caminho novo e aponte --db p/ ele")
        for suffix in ("-wal", "-shm", "-journal"):
            sidecar = Path(str(dest) + suffix)
            if sidecar.exists() or sidecar.is_symlink():
                raise ValueError(
                    "restore: sidecar antigo ao lado do destino "
                    "recusado (WAL velho ressuscitaria dados "
                    "pós-backup); escolha caminho novo limpo")
        if dest.resolve() == src.resolve():
            raise ValueError("restore: destino é o próprio backup")
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.is_symlink() or dest.exists():
            raise ValueError(
                "restore: destino já existe ou é symlink; restaure "
                "p/ caminho novo e aponte --db p/ ele")
        _cleanup_orphan_backup_tmps(dest.parent)
        tmp = dest.parent / (f".fabrica-restore-{os.getpid()}-"
                             f"{secrets.token_hex(8)}.tmp")
        digest = hashlib.sha256()
        fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            with os.fdopen(fd, "wb") as out, open(src, "rb") as inp:
                while chunk := inp.read(1024 * 1024):
                    digest.update(chunk)
                    out.write(chunk)
                out.flush()
                os.fsync(out.fileno())
            sha256 = digest.hexdigest()
            if expected_sha256 is not None \
                    and sha256 != expected_sha256:
                raise ValueError(
                    "restore: sha256 do backup diverge do esperado; "
                    "nada restaurado")
            check = sqlite3.connect(tmp)
            try:
                verdict = [tuple(r) for r in check.execute(
                    "PRAGMA integrity_check(10)")]
            finally:
                check.close()
            if verdict != [("ok",)]:
                raise sqlite3.DatabaseError(
                    "restore: backup não passou no integrity_check; "
                    "nada restaurado")
            restored = Store(tmp)  # migra e valida o conteudo gravado
            try:
                restored.status()
            finally:
                restored.close()
            # Dobra qualquer WAL do temporario p/ o arquivo principal:
            # sidecar do tmp nao acompanha o hardlink p/ o destino.
            fold = sqlite3.connect(tmp)
            try:
                fold.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                fold.execute("PRAGMA journal_mode=DELETE")
            finally:
                fold.close()
            for suffix in ("-wal", "-shm", "-journal"):
                Path(str(tmp) + suffix).unlink(missing_ok=True)
            fd = os.open(tmp, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            for suffix in ("-wal", "-shm", "-journal"):
                sidecar = Path(str(dest) + suffix)
                if sidecar.exists() or sidecar.is_symlink():
                    raise ValueError(
                        "restore: sidecar surgiu ao lado do destino; "
                        "nada restaurado")
            try:
                dest.hardlink_to(tmp)
            except FileExistsError as exc:
                raise ValueError(
                    "restore: destino já existe ou é symlink; "
                    "restaure p/ caminho novo") from exc
            dir_fd = os.open(dest.parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        finally:
            tmp.unlink(missing_ok=True)
            for suffix in ("-wal", "-shm", "-journal"):
                Path(str(tmp) + suffix).unlink(missing_ok=True)
        return {"path": dest, "sha256": sha256,
                "schema_version": SCHEMA_VERSION}

    def close(self) -> None:
        self.db.close()

    def seed_agents(self) -> None:
        # Sem escrita quando ja semeado identico: toda abertura de Store
        # reescrevia os agentes, logo abrir um Store sob trava de escrita
        # de outro worker falhava em seed_agents apos o busy_timeout
        # (sonda workers 2026-12-30 j). Agentes extras sao preservados,
        # como no INSERT OR REPLACE anterior.
        if self._agents_seeded():
            return
        desired = [(a.id, a.name, a.responsibility,
                    json.dumps(a.capabilities)) for a in AGENTS]
        own_tx = not self.db.in_transaction
        if own_tx:
            self.db.execute("BEGIN IMMEDIATE")
        try:
            self.db.executemany(
                "INSERT OR REPLACE INTO agents VALUES (?,?,?,?)", desired)
            if own_tx:
                self.db.execute("COMMIT")
        except BaseException:
            if own_tx and self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise

    def add_project(self, project: Project) -> None:
        project = _validate_project(project)
        # Atomico sob BEGIN IMMEDIATE: checar-depois-inserir fora de
        # transacao fazia workers concorrentes vazarem IntegrityError cru
        # (sonda workers 2026-12-30 h1/h2: so 1-2 ok em 8), inclusive no
        # cadastro identico, que e idempotente por desenho.
        own_tx = not self.db.in_transaction
        if own_tx:
            self.db.execute("BEGIN IMMEDIATE")
        try:
            existing = self.db.execute(
                "SELECT * FROM projects WHERE id=?", (project.id,)).fetchone()
            if existing is not None:
                if Project(**dict(existing)) == project:
                    if own_tx:
                        self.db.execute("COMMIT")
                    return  # idempotente: mesmo cadastro, nada muda
                raise ValueError(
                    f"Projeto '{project.id}' já cadastrado com dados diferentes; "
                    "recadastro divergente exige decisão explícita, não sobrescrita silenciosa.")
            self.db.execute(
                "INSERT INTO projects VALUES (?,?,?,?,?,?,?)",
                (project.id, project.name, project.repository, project.authorized_branch,
                 project.local_path, project.test_command, project.build_command),
            )
            if own_tx:
                self.db.execute("COMMIT")
        except BaseException:
            if own_tx and self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise

    @staticmethod
    def _row_to_project(row: sqlite3.Row) -> Project:
        # Leitura também valida: banco antigo/adulterado com branch
        # protegida (main/master/PLAY), repository-URL ou comando com
        # quebra de linha não pode voltar a circular como cadastro válido
        # só porque entrou antes da validação de add_project. Falha
        # fechado com o campo culpado; corrigir exige decisão humana
        # fora da fábrica (nunca reescrever o cadastro em silêncio).
        try:
            return _validate_project(Project(**dict(row)))
        except ValueError as exc:
            raise ValueError(
                f"Projeto gravado inválido ({row['id']!r}): {exc}") from exc

    def get_project(self, project_id: str) -> Project:
        row = self.db.execute("SELECT * FROM projects WHERE id=?", (project_id,)).fetchone()
        if row is None:
            raise KeyError(f"Projeto não cadastrado: {project_id}")
        return self._row_to_project(row)

    def list_projects(self) -> list[Project]:
        return [self._row_to_project(r) for r in
                self.db.execute("SELECT * FROM projects ORDER BY name")]

    def create_task(self, *, project_id: str, agent_id: str, title: str, kind: str,
                    depends_on: list[int] | None = None, payload: dict | None = None,
                    max_attempts: int = 3, idempotency_key: str | None = None) -> int:
        # Validação na entrada: sem isto, max_attempts<=0 criava tarefa zumbi
        # (claim exige attempts<max_attempts, nunca reivindicável), título/
        # kind vazios e payload não-dict quebravam o tipo de Task.payload, e
        # projeto/agente/dependência inexistentes vazavam IntegrityError cru.
        if not isinstance(title, str) or not title.strip() or len(title.strip()) > 200:
            raise ValueError("task.title vazio ou maior que 200 caracteres")
        title = title.strip()
        if any(ord(c) < 32 or ord(c) == 127 for c in title):
            # Titulo com quebra de linha interna gravava e so quebrava na
            # leitura (_row_to_task), virando cabeca venenosa da fila.
            raise ValueError("task.title com caractere de controle")
        if not isinstance(kind, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", kind):
            raise ValueError(f"task.kind inválido: {kind!r}")
        if isinstance(max_attempts, bool) or not isinstance(max_attempts, int) \
                or not 1 <= max_attempts <= 20:
            raise ValueError("task.max_attempts deve ser inteiro entre 1 e 20")
        if payload is not None:
            _strict_json_object(payload, "task.payload")
        try:
            payload_json = json.dumps(payload or {}, ensure_ascii=False, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"task.payload não serializável em JSON: {exc}") from exc
        if len(payload_json) > 65_536:
            raise ValueError("task.payload maior que 64 KiB serializado")
        if depends_on is not None and not isinstance(depends_on, (list, tuple)):
            # depends_on=5 vazava TypeError cru; "12" iterava caracteres.
            raise ValueError("task.depends_on deve ser lista de ids")
        deps: list[int] = []
        for dep in (depends_on or []):
            if isinstance(dep, bool) or not isinstance(dep, int):
                raise ValueError(f"task.depends_on inválido: {dep!r}")
            if dep not in deps:
                deps.append(dep)
        if idempotency_key is not None and (
                not isinstance(idempotency_key, str)
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9:._-]{0,127}",
                                    idempotency_key)):
            # Sem formato estrito, " k1 ", "k1\n" e "k1" eram chaves
            # distintas e a repeticao criava tarefa duplicada (sonda
            # efeitos 2026-12-30). Mesmo alfabeto da chave de relatorio.
            raise ValueError("task.idempotency_key invalida")
        # Atomico sob BEGIN IMMEDIATE: existencia, idempotencia e INSERT
        # sem outro escritor no meio. Sem isto, creates concorrentes com a
        # mesma idempotency_key passavam todos na checagem e os perdedores
        # vazavam IntegrityError cru (sonda a1/a2: 1 ok, 7 IntegrityError),
        # em vez de devolver o mesmo id (dados iguais) ou o ValueError
        # nomeado de reutilizacao divergente.
        own_tx = not self.db.in_transaction
        if own_tx:
            self.db.execute("BEGIN IMMEDIATE")
        try:
            # Existência com erro nomeado (FK continua como rede de segurança).
            self.get_project(project_id)  # KeyError se não cadastrado
            # Canonico, nao "existe no banco": agente extra/adulterado
            # inserido direto no SQLite era aceito e executava tarefas
            # (sonda agentes 2026-12-31, agente 'rogue' com capabilities
            # push/merge). Capabilities declaradas nao autorizam nada;
            # quem executa e o kind, com dono conferido no orquestrador.
            if agent_id not in AGENTS_BY_ID:
                raise KeyError(f"Agente não cadastrado: {agent_id}")
            for dep in deps:
                # Dependência precisa preexistir: aresta só p/ tarefa mais antiga,
                # logo ciclo de dependências é impossível por construção.
                if self.db.execute("SELECT 1 FROM tasks WHERE id=?",
                                   (dep,)).fetchone() is None:
                    raise KeyError(f"Dependência não encontrada: {dep}")
            if idempotency_key:
                existing = self.db.execute(
                    "SELECT * FROM tasks WHERE idempotency_key=?",
                    (idempotency_key,)).fetchone()
                if existing:
                    old = self._row_to_task(existing)
                    old_deps = sorted(r[0] for r in self.db.execute(
                        "SELECT depends_on FROM task_dependencies WHERE task_id=?",
                        (old.id,)))
                    if (old.project_id, old.agent_id, old.title, old.kind,
                            old.max_attempts, old.payload, old_deps) != (
                            project_id, agent_id, title, kind,
                            max_attempts, payload or {}, sorted(deps)):
                        raise ValueError(
                            f"idempotency_key {idempotency_key!r} já usada pela "
                            f"tarefa {old.id} com dados diferentes; reutilização "
                            "divergente não é silenciosa.")
                    if own_tx:
                        self.db.execute("COMMIT")
                    return old.id
            now = _now()
            cursor = self.db.execute(
                """INSERT INTO tasks
                   (project_id,agent_id,title,kind,max_attempts,payload,idempotency_key,created_at,updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                (project_id, agent_id, title, kind, max_attempts,
                 payload_json, idempotency_key, now, now),
            )
            task_id = int(cursor.lastrowid)
            self.db.executemany(
                "INSERT INTO task_dependencies VALUES (?,?)",
                [(task_id, dep) for dep in deps],
            )
            self._event(task_id, "info", f"Tarefa criada: {title}")
            if own_tx:
                self.db.execute("COMMIT")
            return task_id
        except BaseException:
            if own_tx and self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise

    def _event(self, task_id: int | None, level: str, message: str) -> None:
        # Evento é evidência compartilhável (status JSON/painel): segredo
        # colado na mensagem saía cru e mensagem gigante (5 MB sondados)
        # inchava o banco/status sem teto. Redige e trunca na escrita;
        # status() redige de novo p/ banco antigo/adulterado.
        message = redact_text(message)
        if len(message) > 2000:
            message = message[:2000] + "… [truncado]"
        self.db.execute(
            "INSERT INTO events(task_id,level,message,created_at) VALUES (?,?,?,?)",
            (task_id, level, message, _now()),
        )

    def log(self, task_id: int | None, message: str, level: str = "info") -> None:
        if level not in {"info", "warning", "error"}:
            raise ValueError(f"level inválido: {level!r}")
        if not isinstance(message, str) or not message.strip() \
                or "\x00" in message:
            raise ValueError("message vazia ou com NUL")
        if task_id is not None:
            self.get_task(task_id)  # KeyError: evento não aponta p/ o nada
        # own_tx: `with self.db` commitava a transacao do chamador no
        # sucesso e fazia rollback dela na falha (sonda efeitos
        # 2026-12-30), igual ao add_report antes da correcao.
        own_tx = not self.db.in_transaction
        if own_tx:
            self.db.execute("BEGIN IMMEDIATE")
        try:
            self._event(task_id, level, message)
            if own_tx:
                self.db.execute("COMMIT")
        except BaseException:
            if own_tx and self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise

    def _block_terminal_dependents(self) -> list[int]:
        """Dependente pending de tarefa failed/blocked vira blocked.

        failed/blocked sao terminais (sem caminho de volta na Store), logo
        o dependente nunca seria reivindicavel: ficava pending p/ sempre,
        sem estado terminal nem evento (sonda e1/e2, inclusive transitivo
        A->B->C e create sobre dependencia ja failed). A varredura e
        recursiva so atraves de pending/waiting_approval: dependente de
        tarefa done/running nao e tocado. Quem chama ja esta em transacao.
        """
        rows = self.db.execute(
            """WITH RECURSIVE doomed(id) AS (
                 SELECT d.task_id FROM task_dependencies d
                 JOIN tasks dep ON dep.id=d.depends_on
                 JOIN tasks t ON t.id=d.task_id
                 WHERE dep.status IN ('failed','blocked')
                   AND t.status IN ('pending','waiting_approval')
                 UNION
                 SELECT d.task_id FROM task_dependencies d
                 JOIN doomed ON doomed.id=d.depends_on
                 JOIN tasks t ON t.id=d.task_id
                 WHERE t.status IN ('pending','waiting_approval'))
               UPDATE tasks SET status='blocked',
                 error=CASE WHEN error='' THEN
                   'Dependência em estado terminal (failed/blocked): '
                   || 'tarefa nunca executável.' ELSE error END,
                 next_attempt_at=NULL, updated_at=?
               WHERE status='pending' AND id IN (SELECT id FROM doomed)
               RETURNING id""",
            (_now(),),
        ).fetchall()
        ids = [int(r[0]) for r in rows]
        for task_id in ids:
            self._event(task_id, "warning",
                        "Tarefa bloqueada: dependência em estado terminal "
                        "(failed/blocked), nunca executável.")
        return ids

    def recover_interrupted(self, *, stale_after_minutes: int = 60) -> int:
        """Return stale running tasks to the queue without repeating done work.

        Esgotada (attempts==max_attempts) vira 'failed', nao pending:
        pending com attempts==max nunca e reivindicavel (claim exige
        attempts<max) e prendia os dependentes p/ sempre (sonda d1).
        started_at e parseado, nao comparado como texto: 'lixo'/futuro/
        sem fuso nao provam interrupcao e ficam running (nao duplicar
        execucao possivelmente viva; corrigir exige decisao humana),
        em vez de ''/naive antigo serem "recuperados" lexicograficamente.
        """
        if isinstance(stale_after_minutes, bool) \
                or not isinstance(stale_after_minutes, int) \
                or not 0 <= stale_after_minutes <= STALE_MAX_MINUTES:
            # Negativo poria o corte no futuro e "recuperaria" tarefa que
            # acabou de começar, duplicando execução em andamento; gigante
            # vazava OverflowError (sonda d2).
            raise ValueError(
                f"stale_after_minutes deve ser inteiro entre 0 e "
                f"{STALE_MAX_MINUTES}")
        cutoff = datetime.now(UTC) - timedelta(minutes=stale_after_minutes)
        own_tx = not self.db.in_transaction
        if own_tx:
            self.db.execute("BEGIN IMMEDIATE")
        try:
            rows = self.db.execute(
                "SELECT * FROM tasks WHERE status='running' ORDER BY id"
            ).fetchall()
            recovered = failed = 0
            for row in rows:
                try:
                    max_attempts = _int_field(
                        row["max_attempts"], "task.max_attempts", 1, 20)
                    attempts = _int_field(
                        row["attempts"], "task.attempts", 0, max_attempts)
                except ValueError:
                    continue  # linha ilegível: não mutar em silêncio
                started_raw = row["started_at"]
                if started_raw is not None:
                    try:
                        started = datetime.fromisoformat(
                            _iso_utc(started_raw, "task.started_at"))
                    except ValueError:
                        continue
                    if started >= cutoff:
                        continue  # recente ou futuro: pode estar viva
                if attempts >= max_attempts:
                    cursor = self.db.execute(
                        """UPDATE tasks SET status='failed', started_at=NULL,
                             next_attempt_at=NULL, updated_at=?,
                             error=CASE WHEN error='' THEN
                               'Interrompida na última tentativa: marcada '
                               || 'failed na recuperação.' ELSE error END
                           WHERE id=? AND status='running'""",
                        (_now(), row["id"]),
                    )
                    failed += cursor.rowcount
                else:
                    cursor = self.db.execute(
                        """UPDATE tasks SET status='pending', started_at=NULL,
                             next_attempt_at=NULL, updated_at=?
                           WHERE id=? AND status='running'""",
                        (_now(), row["id"]),
                    )
                recovered += cursor.rowcount
            if recovered:
                message = f"{recovered} tarefa(s) interrompida(s) recuperada(s)."
                if failed:
                    message += f" {failed} esgotada(s) marcada(s) failed."
                self._event(None, "warning", message)
            if failed:
                self._block_terminal_dependents()
            if own_tx:
                self.db.execute("COMMIT")
            return recovered
        except BaseException:
            if own_tx and self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise

    def claim_next_task(self) -> Task | None:
        """Reivindicação atômica sob BEGIN IMMEDIATE, pulando linha venenosa.

        Candidatas em ordem de id sao validadas ANTES de reivindicar
        (linha propria e dependencias done legiveis): payload invalido na
        cabeca fazia todo claim levantar ValueError com rollback e as
        seguintes nunca rodavam (sonda f1); dependencia done com result
        ilegivel era reivindicavel sobre evidencia quebrada (sonda b1); e
        next_attempt_at adulterado '0000-lixo' era apagado pelo UPDATE
        antes da validacao, executando a tarefa (sonda f1). Linha
        invalida fica pending, intocada e nunca executada (fail-closed);
        corrigir/quarentenar exige decisao humana. Dependentes de
        failed/blocked sao bloqueados antes da selecao.
        """
        now = _now()
        # Participa de transacao externa em vez de quebrar com
        # OperationalError cru (sonda workers 2026-12-30 g1); quem abriu
        # a transacao decide commit/rollback, inclusive do claim.
        own_tx = not self.db.in_transaction
        if own_tx:
            self.db.execute("BEGIN IMMEDIATE")
        try:
            self._block_terminal_dependents()
            candidate_ids = [r[0] for r in self.db.execute(
                """SELECT t.id FROM tasks t
                   WHERE t.status='pending' AND t.attempts < t.max_attempts
                     AND (t.next_attempt_at IS NULL OR t.next_attempt_at <= ?)
                     AND NOT EXISTS (
                       SELECT 1 FROM task_dependencies d
                       JOIN tasks dep ON dep.id=d.depends_on
                       WHERE d.task_id=t.id AND dep.status != 'done')
                   ORDER BY t.id""",
                (now,),
            )]
            for task_id in candidate_ids:
                row = self.db.execute(
                    "SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
                try:
                    candidate = self._row_to_task(row)
                    if candidate.claim_generation >= 2**63 - 1:
                        # Teto int64: claim_generation+1 transborda
                        # p/ REAL no SQLite e o ValueError da leitura
                        # do RETURNING bloqueava a fila inteira
                        # (sonda migracao-geracao C-max). Venenosa:
                        # pula sem executar, como linha ilegivel.
                        continue
                    for dep in self.db.execute(
                            """SELECT dep.* FROM task_dependencies d
                               JOIN tasks dep ON dep.id=d.depends_on
                               WHERE d.task_id=?""", (task_id,)):
                        if self._row_to_task(dep).status is not TaskStatus.DONE:
                            raise ValueError("dependência não está done")
                except ValueError:
                    continue  # venenosa/ilegível: pula, não executa
                claimed = self.db.execute(
                    """UPDATE tasks
                       SET status='running', attempts=attempts+1,
                           claim_generation=claim_generation+1,
                           started_at=?, updated_at=?, next_attempt_at=NULL
                       WHERE id=? AND status='pending'
                       RETURNING *""",
                    (now, now, task_id),
                ).fetchone()
                if claimed is None:
                    continue
                self._event(task_id, "info", "Tarefa iniciada.")
                task = self._row_to_task(claimed)
                if own_tx:
                    self.db.execute("COMMIT")
                return task
            if own_tx:
                self.db.execute("COMMIT")
            return None
        except BaseException:
            if own_tx and self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise

    @staticmethod
    def _row_to_task(row: sqlite3.Row) -> Task:
        # Leitura também valida (mesmo princípio de _row_to_project):
        # tarefa gravada/adulterada com payload não-objeto ou NaN,
        # attempts negativo, max_attempts gigante ou backoff ilegível
        # circulava como válida e quebrava/enganava claim e executor.
        try:
            max_attempts = _int_field(row["max_attempts"], "task.max_attempts", 1, 20)
            title, kind, error = row["title"], row["kind"], row["error"]
            if not isinstance(title, str) or title != title.strip() \
                    or not 1 <= len(title) <= 200 \
                    or any(ord(c) < 32 or ord(c) == 127 for c in title):
                raise ValueError(
                    "task.title vazio, com espaços nas pontas, >200 ou "
                    "com caractere de controle")
            if not isinstance(kind, str) or not _KIND_RE.match(kind):
                raise ValueError(f"task.kind inválido: {kind!r}")
            if not isinstance(row["project_id"], str) \
                    or not _PROJECT_ID_RE.match(row["project_id"]):
                raise ValueError(f"task.project_id inválido: {row['project_id']!r}")
            if not isinstance(row["agent_id"], str) \
                    or not _KIND_RE.match(row["agent_id"]):
                raise ValueError(f"task.agent_id inválido: {row['agent_id']!r}")
            if not isinstance(error, str) or len(error) > 100_000 or "\x00" in error:
                raise ValueError("task.error deve ser texto de até 100000 caracteres")
            try:
                status = TaskStatus(row["status"])
            except ValueError as exc:
                raise ValueError(f"task.status inválido: {row['status']!r}") from exc
            return Task(
                id=_int_field(row["id"], "task.id", 1, 2**63 - 1),
                project_id=row["project_id"], agent_id=row["agent_id"],
                title=title, kind=kind, status=status,
                attempts=_int_field(row["attempts"], "task.attempts", 0, max_attempts),
                max_attempts=max_attempts,
                payload=_json_object(row["payload"], "task.payload", 65_536),
                result=_json_object(row["result"], "task.result", 1_000_000),
                error=error,
                next_attempt_at=_iso_utc(
                    row["next_attempt_at"] if "next_attempt_at" in row.keys() else None,
                    "task.next_attempt_at"),
                claim_generation=_int_field(
                    row["claim_generation"]
                    if "claim_generation" in row.keys() else 0,
                    "task.claim_generation", 0, 2**63 - 1),
            )
        except ValueError as exc:
            raise ValueError(
                f"Tarefa gravada inválida ({row['id']!r}): {exc}") from exc

    def get_task(self, task_id: int) -> Task:
        task_id = _strict_id(task_id, "task_id")
        row = self.db.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
        if row is None:
            raise KeyError(f"Tarefa não encontrada: {task_id}")
        return self._row_to_task(row)

    @staticmethod
    def _expected_attempts(value) -> int | None:
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, int) \
                or not 1 <= value <= 20:
            raise ValueError("expected_attempts deve ser inteiro entre 1 e 20")
        return value

    @staticmethod
    def _expected_generation(value) -> int | None:
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, int) \
                or not 1 <= value <= 2**63 - 1:
            raise ValueError(
                "expected_generation deve ser inteiro positivo")
        return value

    @staticmethod
    def _ownership_lost(task_id, expected, generation, task, verb):
        return TaskOwnershipLostError(
            f"Tarefa {task_id}: tentativa {expected} "
            f"(geracao {generation}) nao e mais a dona "
            f"(status '{task.status.value}', attempts {task.attempts}, "
            f"geracao {task.claim_generation}); {verb} do worker "
            f"antigo recusada.")

    def complete_task(self, task_id: int, result: dict, *,
                      expected_attempts: int | None = None,
                      expected_generation: int | None = None) -> None:
        """Só running -> done, uma vez. Antes, tarefa pending virava done sem
        nunca ser reivindicada, done tinha a evidência (result) sobrescrita
        por uma segunda chamada e id inexistente era no-op silencioso.

        expected_attempts (fencing): a tentativa reivindicada pelo worker.
        Sem ele, worker antigo apos recover + novo claim concluía a
        tentativa do outro com o resultado velho (sonda workers d1); com
        ele, a divergência levanta TaskOwnershipLostError sem mutar nada.
        Chamador direto sem o token segue sem fencing (compatibilidade);
        o orquestrador sempre passa o token do claim.

        Token completo (sonda contencao-multiprocesso 2026-12-31):
        attempts sozinho NAO e unico -- release_claim decrementa e o
        proximo claim reutiliza o mesmo attempts, logo worker antigo
        concluía o claim novo (provado entre processos). O token do
        orquestrador e (expected_attempts, expected_generation), com
        claim_generation monotona por claim. Com o token completo,
        repetir complete com o MESMO resultado apos commit sem ack e
        idempotente (sucesso sem novo evento); resultado divergente
        com o mesmo token e recusado sem sobrescrever. Sem generation
        o comportamento legado se mantem (fencing parcial)."""
        _strict_json_object(result, "result")
        try:
            result_json = json.dumps(result, ensure_ascii=False, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"result não serializável em JSON: {exc}") from exc
        if len(result_json) > 1_000_000:
            # Sem o teto na escrita, result gigante gravava 'done' ilegivel
            # (leitura corta em 1_000_000) e o dependente era reivindicavel
            # sobre evidencia quebrada (sonda b1). Recusar mantem running.
            raise ValueError("result maior que 1000000 caracteres serializado")
        expected = self._expected_attempts(expected_attempts)
        generation = self._expected_generation(expected_generation)
        # Leitura e UPDATE na mesma transacao (propria ou do chamador):
        # antes a leitura era fora e o `with self.db` commitava a
        # transacao externa do chamador (sonda workers g2).
        own_tx = not self.db.in_transaction
        if own_tx:
            self.db.execute("BEGIN IMMEDIATE")
        try:
            task = self.get_task(task_id)  # KeyError se não existe
            if generation is not None \
                    and task.claim_generation != generation:
                raise self._ownership_lost(
                    task_id, expected, generation, task, "conclusao")
            if task.status is TaskStatus.DONE and expected is not None \
                    and generation is not None \
                    and task.attempts == expected:
                # Commit anterior sem ack: mesmo token + mesmo resultado
                # = repeticao idempotente; divergente nunca sobrescreve.
                stored = json.dumps(task.result, ensure_ascii=False,
                                    sort_keys=True, allow_nan=False)
                incoming = json.dumps(result, ensure_ascii=False,
                                      sort_keys=True, allow_nan=False)
                if stored != incoming:
                    raise self._ownership_lost(
                        task_id, expected, generation, task, "conclusao")
                if own_tx:
                    self.db.execute("COMMIT")
                return
            if expected is not None and (
                    task.attempts != expected
                    or task.status is not TaskStatus.RUNNING):
                raise TaskOwnershipLostError(
                    f"Tarefa {task_id}: tentativa {expected} não é mais a "
                    f"dona (status '{task.status.value}', attempts "
                    f"{task.attempts}); conclusão do worker antigo recusada.")
            cursor = self.db.execute(
                """UPDATE tasks SET status='done', result=?, error='',
                   next_attempt_at=NULL, updated_at=?
                   WHERE id=? AND status='running' AND attempts=?
                     AND claim_generation=?""",
                (result_json, _now(), task_id, task.attempts,
                 task.claim_generation),
            )
            if cursor.rowcount != 1:
                raise ValueError(
                    f"Tarefa {task_id} não está 'running' "
                    f"(está '{task.status.value}'); conclusão recusada.")
            self._event(task_id, "info", "Tarefa concluída com evidências registradas.")
            if own_tx:
                self.db.execute("COMMIT")
        except BaseException:
            if own_tx and self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise

    def fail_task(self, task_id: int, error: str, *,
                  backoff_seconds: int | None = None,
                  expected_attempts: int | None = None,
                  expected_generation: int | None = None) -> TaskStatus:
        """Falha volta p/ fila só após backoff exponencial (None = automático).

        backoff_seconds explícito (ex.: 0) existe p/ testes e decisão manual;
        tarefa esgotada (failed) nunca ganha next_attempt_at.
        expected_attempts: fencing igual ao de complete_task — sem ele,
        worker antigo falhava a tentativa nova de outro worker (sonda
        workers d3) e o destino pending/failed saía de leitura velha.
        Com o token completo (attempts+generation), repetir fail com o
        mesmo erro apos commit sem ack devolve o status ja gravado sem
        consumir de novo nem estender o backoff (sonda
        contencao-multiprocesso); erro divergente e recusado.
        """
        if not isinstance(error, str) or not error.strip():
            raise ValueError("error vazio: falha sem evidência não é registrada")
        if backoff_seconds is not None and (
                isinstance(backoff_seconds, bool)
                or not isinstance(backoff_seconds, int)
                or not 0 <= backoff_seconds <= BACKOFF_MAX_SECONDS):
            # Validado antes e sempre (inclusive esgotada, onde era
            # ignorado): True/1.9/"5" coagiam via int(), -5 virava 0 em
            # silêncio e gigante/nan/inf vazavam OverflowError (sonda c3/c4).
            raise ValueError(
                f"backoff_seconds deve ser inteiro entre 0 e "
                f"{BACKOFF_MAX_SECONDS}")
        # Erro de executor e evidência de máquina: truncar com marcador
        # (como _event) em vez de recusar a transição ou gravar ilegível
        # acima do teto de leitura de 100_000/NUL (sonda c1/c2).
        error = error.replace("\x00", "�")
        if len(error) > 100_000:
            marker = "… [truncado]"
            error = error[:100_000 - len(marker)] + marker
        expected = self._expected_attempts(expected_attempts)
        generation = self._expected_generation(expected_generation)
        own_tx = not self.db.in_transaction
        if own_tx:
            self.db.execute("BEGIN IMMEDIATE")
        try:
            task = self.get_task(task_id)
            if generation is not None \
                    and task.claim_generation != generation:
                raise self._ownership_lost(
                    task_id, expected, generation, task, "falha")
            if expected is not None and generation is not None \
                    and task.attempts == expected and task.status in (
                        TaskStatus.PENDING, TaskStatus.FAILED):
                if task.error != error:
                    raise self._ownership_lost(
                        task_id, expected, generation, task, "falha")
                if own_tx:
                    self.db.execute("COMMIT")
                return task.status  # repeticao idempotente, sem mutar
            if expected is not None and (
                    task.attempts != expected
                    or task.status is not TaskStatus.RUNNING):
                raise TaskOwnershipLostError(
                    f"Tarefa {task_id}: tentativa {expected} não é mais a "
                    f"dona (status '{task.status.value}', attempts "
                    f"{task.attempts}); falha do worker antigo recusada.")
            if task.status is not TaskStatus.RUNNING:
                # Sem isto, fail_task ressuscitava tarefa done p/ pending
                # (mantendo o result) e reabria blocked/failed/waiting_approval.
                raise ValueError(
                    f"Tarefa {task_id} não está 'running' "
                    f"(está '{task.status.value}'); falha recusada.")
            status = TaskStatus.PENDING if task.attempts < task.max_attempts else TaskStatus.FAILED
            next_attempt_at = None
            if status is TaskStatus.PENDING:
                delay = retry_delay_seconds(task.attempts) if backoff_seconds is None \
                    else backoff_seconds
                if delay:
                    next_attempt_at = (datetime.now(UTC) + timedelta(seconds=delay)).isoformat()
            cursor = self.db.execute(
                """UPDATE tasks SET status=?, error=?, started_at=NULL,
                   next_attempt_at=?, updated_at=?
                   WHERE id=? AND status='running' AND attempts=?
                     AND claim_generation=?""",
                (status.value, error, next_attempt_at, _now(), task_id,
                 task.attempts, task.claim_generation),
            )
            if cursor.rowcount != 1:
                raise ValueError(f"Tarefa {task_id} mudou de estado; falha recusada.")
            self._event(task_id, "error", error)
            if status is TaskStatus.FAILED:
                # Dependente pending não espera o próximo claim p/ ganhar
                # estado terminal (sonda e1).
                self._block_terminal_dependents()
            if own_tx:
                self.db.execute("COMMIT")
            return status
        except BaseException:
            if own_tx and self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise

    def release_claim(self, task_id: int, reason: str, *,
                      expected_attempts: int,
                      delay_seconds: int = 5,
                      expected_generation: int | None = None) -> TaskStatus:
        """Devolve claim por transitorio SEM consumir a tentativa.

        Sonda retry-backoff 2026-12-31: StoreBusyError dentro da
        execucao (leitura/add_report sob trava) caia no fail_task:
        consumia tentativa, adiava 30 s+ e com max_attempts=1 virava
        'failed' terminal por trava momentanea. Aqui attempts volta
        ao valor pre-claim e a tarefa reentra 'pending' apos
        delay_seconds curto (nao e loop quente no run_until_idle nem
        o backoff de falha real). Fencing obrigatorio
        (expected_attempts do claim): posse perdida recusa sem mutar.
        So p/ transitorio antes de efeito nao idempotente: quem ja
        executou efeito nao pode liberar p/ reexecucao (duplicaria);
        nesse caso a tarefa fica 'running' p/ recover/fencing.
        Com expected_generation (token completo), repetir o release
        apos commit sem ack e idempotente: pending com attempts ja
        decrementado e mesmo motivo devolve pending sem decrementar
        de novo; apos novo claim a geracao muda e o token antigo e
        recusado (sonda contencao-multiprocesso)."""
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("reason vazio: liberacao sem evidencia")
        if isinstance(delay_seconds, bool) \
                or not isinstance(delay_seconds, int) \
                or not 0 <= delay_seconds <= BACKOFF_MAX_SECONDS:
            raise ValueError(
                f"delay_seconds deve ser inteiro entre 0 e "
                f"{BACKOFF_MAX_SECONDS}")
        expected = self._expected_attempts(expected_attempts)
        if expected is None:
            raise ValueError("expected_attempts e obrigatorio (fencing)")
        generation = self._expected_generation(expected_generation)
        reason = reason.replace("\x00", "�")[:1000]
        own_tx = not self.db.in_transaction
        if own_tx:
            self.db.execute("BEGIN IMMEDIATE")
        try:
            task = self.get_task(task_id)
            if generation is not None \
                    and task.claim_generation != generation:
                raise self._ownership_lost(
                    task_id, expected, generation, task, "liberacao")
            if generation is not None \
                    and task.status is TaskStatus.PENDING \
                    and task.attempts == expected - 1 \
                    and task.error == reason:
                if own_tx:
                    self.db.execute("COMMIT")
                return TaskStatus.PENDING  # ja liberado; nao decrementar 2x
            if task.attempts != expected \
                    or task.status is not TaskStatus.RUNNING:
                raise TaskOwnershipLostError(
                    f"Tarefa {task_id}: tentativa {expected} não é mais a "
                    f"dona (status '{task.status.value}', attempts "
                    f"{task.attempts}); liberacao do worker antigo recusada.")
            next_attempt_at = None
            if delay_seconds:
                next_attempt_at = (datetime.now(UTC)
                                   + timedelta(seconds=delay_seconds)
                                   ).isoformat()
            cursor = self.db.execute(
                """UPDATE tasks SET status='pending',
                       attempts=attempts-1, error=?, started_at=NULL,
                       next_attempt_at=?, updated_at=?
                   WHERE id=? AND status='running' AND attempts=?
                     AND claim_generation=?""",
                (reason, next_attempt_at, _now(), task_id, expected,
                 task.claim_generation),
            )
            if cursor.rowcount != 1:
                raise ValueError(
                    f"Tarefa {task_id} mudou de estado; liberacao recusada.")
            self._event(task_id, "warning",
                        f"Claim liberado sem consumir tentativa: {reason}")
            if own_tx:
                self.db.execute("COMMIT")
            return TaskStatus.PENDING
        except BaseException:
            if own_tx and self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise

    # ------------------------------------------------------ approvals ---
    # approve  -> task back to 'pending'; approval usable exactly once and
    #             only for the same action + payload hash it was granted for
    # reject   -> task 'blocked' (terminal until a human creates new work)
    # retry    -> task back to 'pending' with attempts reset, capped by
    #             MAX_APPROVAL_RETRIES so reject/retry cannot loop forever
    MAX_APPROVAL_RETRIES = 3

    @staticmethod
    def payload_hash(payload: dict | None) -> str:
        """Hash canonico estrito do payload aprovado.

        Chaves nao-texto colidiam apos json.dumps ({1:'a'} == {'1':'a'},
        {True:1} == {'true':1}): aprovacao concedida p/ um payload valia
        p/ outro. Tipos fora do JSON (tuple/set/objeto) e payload gigante
        tambem sao recusados antes de gravar.
        """
        def check(value, depth=0):
            if depth > 20:
                raise ValueError("payload aninhado demais (>20)")
            if value is None or isinstance(value, (bool, int, str)):
                return
            if isinstance(value, float):
                if value != value or value in (float("inf"), float("-inf")):
                    raise ValueError("payload não serializável em JSON: float não finito")
                return
            if isinstance(value, list):
                for item in value:
                    check(item, depth + 1)
                return
            if isinstance(value, dict):
                for key, item in value.items():
                    if not isinstance(key, str):
                        raise ValueError(
                            f"payload com chave nao-texto: {key!r}")
                    check(item, depth + 1)
                return
            raise ValueError(
                f"payload com tipo nao-JSON: {type(value).__name__}")
        if payload is not None and not isinstance(payload, dict):
            raise ValueError("payload deve ser um objeto (dict)")
        check(payload or {})
        try:
            canonical = json.dumps(payload or {}, sort_keys=True,
                                   ensure_ascii=False, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"payload nao serializavel em JSON: {exc}") from exc
        if len(canonical.encode()) > 65_536:
            raise ValueError("payload canonico maior que 65536 bytes")
        return hashlib.sha256(canonical.encode()).hexdigest()

    def request_approval(self, task_id: int, action: str, *,
                         payload: dict | None = None,
                         expires_in_minutes: int | None = None) -> int:
        """Idempotent: an identical pending request returns the same id.

        Atomico sob BEGIN IMMEDIATE: sem isto, pedidos identicos
        concorrentes duplicavam a pendente (checagem fora de transacao),
        pendente ja expirada era reusada sem renovar o prazo, aprovada
        nao consumida gerava segunda pendente identica (segunda
        autorizacao p/ a mesma operacao) e pendente antiga de payload
        diferente da mesma action ficava orfa decidivel. Pendentes da
        mesma task+action com outro payload sao supersedidas (expired +
        evento) na mesma transacao; actions diferentes nao sao tocadas.
        """
        if isinstance(task_id, bool) or not isinstance(task_id, int):
            raise ValueError(
                f"task_id deve ser int, nao {type(task_id).__name__}")
        if not isinstance(action, str) or not action.strip() \
                or len(action.strip()) > 100 \
                or any(ord(c) < 32 or ord(c) == 127 for c in action):
            raise ValueError(f"action invalida: {action!r}")
        action = action.strip()
        # Validar prazo ANTES do reuso: com pendente existente, prazo
        # invalido era aceito em silencio.
        expires_at = None
        if expires_in_minutes is not None:
            if isinstance(expires_in_minutes, bool) \
                    or not isinstance(expires_in_minutes, int) \
                    or not 1 <= expires_in_minutes <= 60 * 24 * 30:
                raise ValueError(
                    "expires_in_minutes deve ser inteiro de 1 a 43200 (30 dias)")
            expires_at = (datetime.now(UTC)
                          + timedelta(minutes=expires_in_minutes)).isoformat()
        digest = self.payload_hash(payload)
        own_tx = not self.db.in_transaction
        if own_tx:
            self.db.execute("BEGIN IMMEDIATE")
        try:
            task = self.get_task(task_id)  # KeyError: nada de aprovacao orfa
            if task.status in (TaskStatus.DONE, TaskStatus.FAILED,
                               TaskStatus.BLOCKED):
                raise ValueError(
                    f"Tarefa {task_id} esta '{task.status.value}' "
                    "(terminal); aprovacao recusada.")
            now = _now()
            rows = self.db.execute(
                """SELECT id,status,expires_at,payload_hash FROM approvals
                   WHERE task_id=? AND action=?
                     AND status IN ('pending','approved') ORDER BY id""",
                (task_id, action)).fetchall()
            for row in rows:
                same = row["payload_hash"] == digest
                expired = bool(row["expires_at"]) and row["expires_at"] < now
                if same and row["status"] == "approved" and not expired:
                    # Ja autorizada e nao consumida: nao criar segunda
                    # pendente identica que possa ser aprovada de novo.
                    if own_tx:
                        self.db.execute("COMMIT")
                    return int(row["id"])
                if same and row["status"] == "pending" and not expired:
                    if own_tx:
                        self.db.execute("COMMIT")
                    return int(row["id"])
                if row["status"] == "pending" and (expired or not same):
                    cursor = self.db.execute(
                        """UPDATE approvals SET status='expired',
                           decided_at=? WHERE id=? AND status='pending'""",
                        (now, row["id"]))
                    if cursor.rowcount == 1:
                        motivo = ("expirada" if expired and same else
                                  "supersedida por pedido novo")
                        self._event(
                            task_id, "warning",
                            f"Aprovacao {row['id']} {motivo} sem decisao.")
            prior = self.db.execute(
                """SELECT COALESCE(MAX(retry_count),0) AS n FROM approvals
                   WHERE task_id=? AND action=? AND payload_hash=?""",
                (task_id, action, digest)).fetchone()
            retry_count = prior["n"]
            if not isinstance(retry_count, int) \
                    or isinstance(retry_count, bool) \
                    or not 0 <= retry_count <= 10:
                # Prior adulterado (ex.: 99) era herdado e o pedido novo
                # nascia ilegivel na leitura (teto 0..10).
                raise ValueError(
                    f"retry_count anterior invalido: {retry_count!r}")
            cursor = self.db.execute(
                """INSERT INTO approvals(task_id,action,payload_hash,
                   retry_count,created_at,expires_at) VALUES (?,?,?,?,?,?)""",
                (task_id, action, digest, retry_count, now, expires_at))
            approval_id = int(cursor.lastrowid)
            cursor = self.db.execute(
                """UPDATE tasks SET status='waiting_approval', updated_at=?
                   WHERE id=? AND status IN
                     ('pending','running','waiting_approval')""",
                (now, task_id))
            if cursor.rowcount != 1:
                raise ValueError(
                    f"Tarefa {task_id} mudou de estado; aprovacao recusada.")
            self._event(task_id, "info", f"Aprovacao solicitada: {action}")
            if own_tx:
                self.db.execute("COMMIT")
            return approval_id
        except BaseException:
            if own_tx and self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise

    @staticmethod
    def _row_to_approval(row: sqlite3.Row) -> Approval:
        # Leitura também valida: aprovação gravada/adulterada 'approved'
        # sem decided_by/decided_at, com retry_count negativo ou
        # expires_at ilegível ('9999-lixo' nunca expira na comparação
        # lexicográfica) era devolvida por find_approved como autorização
        # válida. Decisão sem quem/quando não é evidência: falha fechado.
        try:
            try:
                status = ApprovalStatus(row["status"])
            except ValueError as exc:
                raise ValueError(
                    f"approval.status inválido: {row['status']!r}") from exc
            action = row["action"]
            if not isinstance(action, str) or action != action.strip() \
                    or not 1 <= len(action) <= 100 \
                    or any(ord(c) < 32 or ord(c) == 127 for c in action):
                raise ValueError(f"approval.action inválida: {action!r}")
            payload_hash = row["payload_hash"]
            if not isinstance(payload_hash, str) or not (
                    _HASH_RE.match(payload_hash)
                    or (payload_hash == "" and status is ApprovalStatus.PENDING)):
                # '' só é tolerado em pendente legada (Fase 1); decidida
                # sem hash não prova p/ qual payload foi concedida.
                raise ValueError("approval.payload_hash deve ser sha256 hex")
            decided_by, reason = row["decided_by"], row["reason"]
            if not isinstance(decided_by, str) or len(decided_by) > 200 \
                    or "\x00" in decided_by:
                raise ValueError("approval.decided_by deve ser texto até 200")
            if not isinstance(reason, str) or len(reason) > 10_000 \
                    or "\x00" in reason:
                raise ValueError("approval.reason deve ser texto até 10000")
            decided_at = _iso_utc(row["decided_at"], "approval.decided_at")
            if status is ApprovalStatus.PENDING:
                if decided_at is not None or decided_by:
                    raise ValueError(
                        "approval pendente com decisão gravada é inconsistente")
            elif status is ApprovalStatus.EXPIRED:
                if decided_at is None:
                    raise ValueError("approval expirada sem decided_at")
            else:
                if not decided_by.strip() or decided_at is None:
                    raise ValueError(
                        f"approval '{status.value}' sem decided_by/decided_at")
                if status in (ApprovalStatus.REJECTED,
                              ApprovalStatus.RETRY_REQUESTED) \
                        and not reason.strip():
                    raise ValueError(
                        f"approval '{status.value}' sem motivo gravado")
            return Approval(
                id=_int_field(row["id"], "approval.id", 1, 2**63 - 1),
                task_id=_int_field(row["task_id"], "approval.task_id", 1, 2**63 - 1),
                action=action, status=status, payload_hash=payload_hash,
                decided_by=decided_by, reason=reason,
                retry_count=_int_field(
                    row["retry_count"], "approval.retry_count", 0, 10),
                created_at=_iso_utc(row["created_at"], "approval.created_at",
                                    required=True),
                decided_at=decided_at,
                expires_at=_iso_utc(row["expires_at"], "approval.expires_at"))
        except ValueError as exc:
            raise ValueError(
                f"Aprovação gravada inválida ({row['id']!r}): {exc}") from exc

    def get_approval(self, approval_id: int) -> Approval:
        approval_id = _strict_id(approval_id, "approval_id")
        row = self.db.execute(
            "SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
        if row is None:
            raise KeyError(f"Aprovação não encontrada: {approval_id}")
        return self._row_to_approval(row)

    def list_approvals(self, status: ApprovalStatus | None = None) -> list[Approval]:
        rows = self.db.execute(
            "SELECT id FROM approvals WHERE (? IS NULL OR status=?) ORDER BY id",
            (status.value if status else None,
             status.value if status else None)).fetchall()
        return [self.get_approval(int(r["id"])) for r in rows]

    def decide_approval(self, approval_id: int, decision: str, *,
                        decided_by: str, reason: str = "") -> Approval:
        """decision: 'approve' | 'reject' | 'retry'. Decided once, by a named
        human; reject/retry require a reason (evidence for the next attempt).

        Atomico sob BEGIN IMMEDIATE: leitura, expiracao, status da tarefa
        e os dois UPDATEs acontecem sem outro escritor no meio. Sem isto,
        prazo vencendo ou tarefa saindo de waiting_approval entre a
        checagem e a escrita era ignorado (aprovacao expirada gravada,
        tarefa done ressuscitada p/ pending). Tipos/tetos sao validados
        ANTES de gravar: decided_by/reason alem do teto de leitura
        gravavam a decisao e so falhavam no retorno, apos o commit.
        """
        if isinstance(approval_id, bool) or not isinstance(approval_id, int):
            raise ValueError(
                f"approval_id deve ser int, não {type(approval_id).__name__}")
        if not isinstance(decision, str) or decision not in {
                "approve", "reject", "retry"}:
            raise ValueError(f"Decisão inválida: {decision!r}")
        if not isinstance(decided_by, str) or not decided_by.strip() \
                or len(decided_by) > 200 or "\x00" in decided_by:
            raise ValueError(
                "decided_by é obrigatório (quem aprovou?), texto até 200")
        if not isinstance(reason, str) or len(reason) > 10_000 \
                or "\x00" in reason:
            raise ValueError("reason deve ser texto até 10000")
        if decision in {"reject", "retry"} and not reason.strip():
            raise ValueError(f"Motivo obrigatório para '{decision}'")

        own_tx = not self.db.in_transaction
        if own_tx:
            self.db.execute("BEGIN IMMEDIATE")
        try:
            approval = self.get_approval(approval_id)
            if approval.status is not ApprovalStatus.PENDING:
                raise ValueError(
                    f"Aprovação {approval_id} já decidida: "
                    f"{approval.status.value}")
            if approval.expires_at and approval.expires_at < _now():
                cursor = self.db.execute(
                    """UPDATE approvals SET status='expired', decided_at=?
                       WHERE id=? AND status='pending'""",
                    (_now(), approval_id))
                if cursor.rowcount == 1:
                    self._event(approval.task_id, "warning",
                                f"Aprovação {approval_id} expirada sem decisão.")
                if own_tx:
                    self.db.execute("COMMIT")
                raise ValueError(
                    f"Aprovação {approval_id} expirada; solicite outra.")
            task = self.get_task(approval.task_id)
            if task.status is not TaskStatus.WAITING_APPROVAL:
                # Decidir aprovação cuja tarefa já saiu da espera (done/
                # blocked/pending por outro caminho) ressuscitaria a tarefa.
                raise ValueError(
                    f"Tarefa {task.id} não está 'waiting_approval' "
                    f"(está '{task.status.value}'); decisão recusada.")
            if decision == "approve":
                new_status = ApprovalStatus.APPROVED
                task_status = TaskStatus.PENDING
                retry_count = approval.retry_count
            elif decision == "reject":
                new_status = ApprovalStatus.REJECTED
                task_status = TaskStatus.BLOCKED
                retry_count = approval.retry_count
            else:  # retry
                retry_count = approval.retry_count + 1
                if retry_count > self.MAX_APPROVAL_RETRIES:
                    new_status = ApprovalStatus.REJECTED
                    task_status = TaskStatus.BLOCKED
                    reason = (f"{reason} [teto de {self.MAX_APPROVAL_RETRIES} "
                              "retries atingido; tarefa bloqueada]")
                else:
                    new_status = ApprovalStatus.RETRY_REQUESTED
                    task_status = TaskStatus.PENDING
            if len(reason) > 10_000:
                raise ValueError("reason com sufixo do teto passa de 10000")
            cursor = self.db.execute(
                """UPDATE approvals SET status=?, decided_by=?, reason=?,
                   retry_count=?, decided_at=? WHERE id=? AND status='pending'""",
                (new_status.value, decided_by, reason, retry_count,
                 _now(), approval_id))
            if cursor.rowcount != 1:
                raise ValueError(
                    f"Aprovação {approval_id} já decidida por outro caminho.")
            if decision == "retry" and task_status is TaskStatus.PENDING:
                # Fresh attempt budget, but the retry cap bounds the loop.
                cursor = self.db.execute(
                    """UPDATE tasks SET status='pending', attempts=0, error=?,
                       started_at=NULL, updated_at=?
                       WHERE id=? AND status='waiting_approval'""",
                    (f"Retry {retry_count}: {reason}", _now(), task.id))
            else:
                cursor = self.db.execute(
                    """UPDATE tasks SET status=?, error=?, updated_at=?
                       WHERE id=? AND status='waiting_approval'""",
                    (task_status.value,
                     reason if new_status is ApprovalStatus.REJECTED
                     else task.error,
                     _now(), task.id))
            if cursor.rowcount != 1:
                raise ValueError(
                    f"Tarefa {task.id} mudou de estado; decisão recusada.")
            self._event(task.id, "info",
                        f"Aprovação {approval_id} '{approval.action}': "
                        f"{decision} por {decided_by}. {reason}".strip())
            decided = self.get_approval(approval_id)
            if own_tx:
                self.db.execute("COMMIT")
            return decided
        except BaseException:
            if own_tx and self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise

    def find_approved(self, task_id: int, action: str,
                      payload: dict | None = None) -> Approval | None:
        """An unconsumed approval for exactly this action + payload."""
        # Expiração conferida em Python sobre o valor validado/normalizado,
        # não lexicograficamente no SQL (expires_at adulterado tipo
        # '9999-lixo' passava no >= e nunca expirava).
        if isinstance(task_id, bool) or not isinstance(task_id, int) \
                or not 1 <= task_id <= 2**63 - 1:
            raise ValueError("find_approved.task_id deve ser inteiro positivo")
        if not isinstance(action, str) or action != action.strip() \
                or not 1 <= len(action) <= 100 \
                or "\n" in action or "\r" in action or "\x00" in action:
            raise ValueError("find_approved.action inválida")
        digest = self.payload_hash(payload)
        rows = self.db.execute(
            """SELECT id FROM approvals WHERE task_id=? AND action=?
               AND payload_hash=? AND status='approved' ORDER BY id""",
            (task_id, action, digest)).fetchall()
        now = _now()
        for row in rows:
            approval = self.get_approval(int(row["id"]))
            # A linha pode mudar entre o SELECT e a leitura (consumo
            # concorrente): só devolve se continuar aprovada e idêntica
            # em tarefa/action/payload; senão tenta a próxima.
            if approval.status is not ApprovalStatus.APPROVED \
                    or approval.task_id != task_id \
                    or approval.action != action \
                    or approval.payload_hash != digest:
                continue
            if approval.expires_at is None or approval.expires_at >= now:
                return approval
        return None

    # Tolerancia de relogio p/ coerencia temporal da aprovacao: created/
    # decided/expires sao gravados pelo mesmo relogio local; 5 min cobre
    # correcao NTP entre pedido e decisao sem aceitar futuro grosseiro
    # (ex.: decided_at 9999) como evidencia valida.
    _APPROVAL_CLOCK_SKEW = timedelta(minutes=5)
    # request_approval limita expires_in_minutes a 30 dias a partir da
    # criacao; expires_at alem disso nao nasceu do fluxo legitimo.
    _APPROVAL_MAX_TTL = timedelta(days=30)

    def consume_approval(self, approval_id: int) -> Approval:
        """Mark an approved approval as used; it can never authorize again.

        Gate final, sob BEGIN IMMEDIATE e sobre a linha validada:
        find_approved sozinho nao basta (prazo pode vencer ou a tarefa
        pode terminar entre find e consume, e chamador direto pode pular
        o find). Recusa id nao-inteiro, tarefa terminal/inexistente,
        aprovacao expirada e linha temporalmente incoerente
        (decided_at futuro alem da tolerancia, decidido antes de criado,
        expira antes de decidido ou alem do teto de 30 dias do pedido).
        Incoerencia temporal e linha invalida (ValueError comum, nao
        vira pedido novo em silencio); indisponibilidade legitima e
        ApprovalUnavailableError. Dentro de transacao externa aberta,
        participa dela sem commit/rollback proprios (mesmo padrao de
        request/decide), em vez de commitar a transacao do chamador.
        """
        if isinstance(approval_id, bool) or not isinstance(approval_id, int) \
                or not 1 <= approval_id <= 2**63 - 1:
            raise ValueError(
                "consume_approval.approval_id deve ser inteiro positivo")
        own_tx = not self.db.in_transaction
        if own_tx:
            self.db.execute("BEGIN IMMEDIATE")
        try:
            approval = self.get_approval(approval_id)
            if approval.status is not ApprovalStatus.APPROVED:
                raise ApprovalUnavailableError(
                    f"Aprovação {approval_id} não está aprovada/disponível")
            now = datetime.now(UTC)
            created = datetime.fromisoformat(approval.created_at)
            decided = datetime.fromisoformat(approval.decided_at)
            expires = (datetime.fromisoformat(approval.expires_at)
                       if approval.expires_at is not None else None)
            skew = self._APPROVAL_CLOCK_SKEW
            if decided > now + skew or decided < created - skew \
                    or (expires is not None and (
                        expires < decided - skew
                        or expires > created + self._APPROVAL_MAX_TTL + skew)):
                raise ValueError(
                    f"Aprovação {approval_id} com timestamps incoerentes "
                    "(created/decided/expires); consumo recusado.")
            if expires is not None and expires < now:
                raise ApprovalUnavailableError(
                    f"Aprovação {approval_id} expirada; solicite outra.")
            task = self.get_task(approval.task_id)  # KeyError: orfa
            if task.status in (TaskStatus.DONE, TaskStatus.FAILED,
                               TaskStatus.BLOCKED):
                raise ApprovalUnavailableError(
                    f"Tarefa {task.id} está '{task.status.value}' "
                    "(terminal); aprovação não consumível.")
            cursor = self.db.execute(
                "UPDATE approvals SET status='consumed' WHERE id=? AND status='approved'",
                (approval_id,))
            if cursor.rowcount != 1:
                raise ApprovalUnavailableError(
                    f"Aprovação {approval_id} não está aprovada/disponível")
            consumed = self.get_approval(approval_id)
            if own_tx:
                self.db.execute("COMMIT")
            return consumed
        except BaseException:
            if own_tx and self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise

    _REPORT_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:._-]{0,127}$")

    def add_report(self, project_id: str, title: str, body: str,
                   *, idempotency_key: str | None = None) -> int:
        """Grava relatório; com idempotency_key, efeito é no-máximo-uma-vez.

        Sem chave (sonda 2026-12-30 22:44): chamada repetida e 8 workers
        concorrentes gravavam 8 relatórios idênticos, e crash entre o
        efeito e complete_task fazia o recover gravar o 2º. Com chave:
        primeira gravação vence e repetições devolvem o mesmo id (corpo
        é snapshot da 1ª; chave reusada em outro projeto é ValueError).
        Sem chave segue gravando sempre (relatório manual repetido pode
        ser intencional). Não promete exactly-once fora do banco: efeito
        externo continua at-least-once e precisa da própria chave.
        """
        self.get_project(project_id)  # KeyError: relatório não é órfão
        if not isinstance(title, str) or not title.strip() \
                or len(title.strip()) > 200 \
                or any(ord(c) < 32 or ord(c) == 127 for c in title):
            raise ValueError("report.title vazio, >200 ou com controle")
        if not isinstance(body, str) or len(body) > 1_000_000 \
                or "\x00" in body:
            raise ValueError("report.body deve ser texto de até 1.000.000 "
                             "de caracteres, sem NUL")
        if idempotency_key is not None and (
                not isinstance(idempotency_key, str)
                or not self._REPORT_KEY_RE.match(idempotency_key)):
            raise ValueError("report.idempotency_key inválida")
        # own_tx: `with self.db` commitava a transação do chamador.
        own_tx = not self.db.in_transaction
        if own_tx:
            self.db.execute("BEGIN IMMEDIATE")
        try:
            if idempotency_key is not None:
                row = self.db.execute(
                    "SELECT id,project_id FROM reports "
                    "WHERE idempotency_key=?", (idempotency_key,)).fetchone()
                if row is not None:
                    if row[1] != project_id:
                        raise ValueError(
                            "report.idempotency_key já usada em outro "
                            "projeto")
                    if own_tx:
                        self.db.execute("COMMIT")
                    return int(row[0])
            cursor = self.db.execute(
                "INSERT INTO reports(project_id,title,body,created_at,"
                "idempotency_key) VALUES (?,?,?,?,?)",
                (project_id, redact_text(title), redact_text(body), _now(),
                 idempotency_key))
            report_id = int(cursor.lastrowid)
            if own_tx:
                self.db.execute("COMMIT")
            return report_id
        except BaseException:
            if own_tx and self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise

    def _agents_status(self, clean) -> list[dict]:
        # Capabilities nao apareciam no status: divergencia banco x
        # registro canonico era invisivel (sonda agentes 2026-12-31).
        # Mostra o gravado, parseado estrito; invalido vira flag, nao
        # excecao nem valor inventado. canonical=False marca extra.
        rows = clean(self.db.execute(
            "SELECT id,name,responsibility,capabilities FROM agents "
            "ORDER BY name LIMIT 100"),
            ("id", "name", "responsibility", "capabilities"))
        for row in rows:
            raw = row.pop("capabilities")
            try:
                caps = json.loads(raw)
                if not isinstance(caps, list) or not caps or len(set(caps)) != len(caps) \
                        or any(not isinstance(c, str) or not re.fullmatch(
                            r"[a-z][a-z0-9_-]{0,63}", c) for c in caps):
                    raise ValueError
                row["capabilities"] = caps
            except (ValueError, TypeError):
                row["capabilities"] = []
                row["capabilities_invalid"] = True
            row["canonical"] = row.get("id") in AGENTS_BY_ID
        return rows

    def status(self) -> dict:
        # status vira JSON da CLI e HTML do painel (compartilhável): linha
        # antiga/adulterada não pode vazar segredo cru. Contagem só aceita
        # status conhecido (chave livre era o vazamento do painel, que só
        # escapava HTML); texto livre sai redigido e com teto. O erro não
        # ecoa o valor culpado, que pode ser o próprio segredo.
        # Snapshot único (sonda 2026-12-30 23:29): sem transação de leitura,
        # escrita concorrente no meio misturava estados — relatório de
        # projeto ausente da lista de projetos no mesmo status. WAL permite
        # o escritor seguir; o leitor vê um estado só. Listas têm teto com
        # total explícito: truncar em silêncio (20 eventos/relatórios)
        # fazia evidência parcial parecer completa, e projetos/agentes sem
        # teto inchavam o JSON sem limite. Campos de projeto também são
        # redigidos aqui (local_path/comandos saíam crus no JSON).
        def counts(table: str, allowed: set[str]) -> dict:
            result = {}
            for key, total in self.db.execute(
                    f"SELECT status, COUNT(*) FROM {table} GROUP BY status"):
                if key not in allowed:
                    raise ValueError(
                        f"status: {table}.status desconhecido no banco "
                        "(valor não exibido); corrija a linha manualmente")
                result[key] = total
            return result

        def clean(rows, text_fields: tuple[str, ...]) -> list[dict]:
            cleaned = []
            for row in rows:
                item = dict(row)
                for field in text_fields:
                    value = item.get(field)
                    if not isinstance(value, str):
                        raise ValueError(f"status: campo '{field}' deve ser texto")
                    value = redact_text(value)
                    item[field] = value[:2000] + "… [truncado]" \
                        if len(value) > 2000 else value
                cleaned.append(item)
            return cleaned

        def total(table: str) -> int:
            return self.db.execute(
                f"SELECT COUNT(*) FROM {table}").fetchone()[0]

        own_tx = not self.db.in_transaction
        if own_tx:
            self.db.execute("BEGIN")
        try:
            projects = clean(
                [p.__dict__ for p in
                 (self._row_to_project(r) for r in self.db.execute(
                     "SELECT * FROM projects ORDER BY name LIMIT 100"))],
                ("id", "name", "repository", "authorized_branch",
                 "local_path", "test_command", "build_command"))
            # Resumo de completude das tarefas done que produzem
            # evidência de cobertura: done sozinho não diz limpo.
            # Result acima do teto de escrita nem é carregado (NULL ->
            # invalid); leitura em fluxo, um resultado por vez.
            completeness = {
                kind: {"done": 0, "complete": 0, "incomplete": 0,
                       "invalid": 0, "incomplete_reasons": {}}
                for kind in _COMPLETENESS_KINDS}
            for kind, raw in self.db.execute(
                    "SELECT kind, CASE WHEN length(result) > 1000000 "
                    "THEN NULL ELSE result END FROM tasks "
                    "WHERE status='done' AND kind IN (?,?,?)",
                    _COMPLETENESS_KINDS):
                classe, reasons = _classify_completeness(kind, raw)
                entry = completeness[kind]
                entry["done"] += 1
                entry[classe] += 1
                for reason in reasons:
                    entry["incomplete_reasons"][reason] = \
                        entry["incomplete_reasons"].get(reason, 0) + 1
            for entry in completeness.values():
                entry["incomplete_reasons"] = dict(sorted(
                    entry["incomplete_reasons"].items()))
            return {
                "task_completeness": completeness,
                "projects": projects,
                "projects_total": total("projects"),
                "agents": self._agents_status(clean),
                "agents_total": total("agents"),
                "tasks_by_status": counts(
                    "tasks", {s.value for s in TaskStatus}),
                "approvals_by_status": counts(
                    "approvals", {s.value for s in ApprovalStatus}),
                "recent_events": clean(self.db.execute(
                    "SELECT level,message,created_at FROM events "
                    "ORDER BY id DESC LIMIT 20"),
                    ("level", "message", "created_at")),
                "recent_events_total": total("events"),
                "reports": clean(self.db.execute(
                    "SELECT id,project_id,title,created_at FROM reports "
                    "ORDER BY id DESC LIMIT 20"),
                    ("project_id", "title", "created_at")),
                "reports_total": total("reports"),
            }
        finally:
            if own_tx and self.db.in_transaction:
                self.db.execute("ROLLBACK")
