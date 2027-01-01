from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

from .agents import AGENTS
from .models import Approval, ApprovalStatus, Project, Task, TaskStatus
from .security import PROTECTED_BRANCHES, normalize_branch, redact_text


def _now() -> str:
    return datetime.now(UTC).isoformat()


# Retry: espera exponencial com teto (30s, 60s, 120s, ... até 1h), p/ falha
# transitória não virar loop quente consumindo tentativas em milissegundos.
RETRY_BASE_SECONDS = 30
RETRY_MAX_SECONDS = 3600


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
    if not fields["name"] or len(fields["name"]) > 120:
        raise ValueError("project.name vazio ou maior que 120 caracteres")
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
  next_attempt_at TEXT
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
  title TEXT NOT NULL, body TEXT NOT NULL, created_at TEXT NOT NULL
);
"""


class ApprovalUnavailableError(ValueError):
    """Aprovacao nao consumivel: ja consumida/decidida ou expirada.

    Subclasse de ValueError p/ compatibilidade; permite ao chamador
    distinguir indisponibilidade legitima (pedir outra) de linha
    gravada invalida ou erro de programacao, que seguem ValueError
    comum e nao devem virar pedido novo em silencio.
    """


class Store:
    """SQLite technical memory: queue, dependencies, recovery and audit log."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # timeout/busy_timeout: claim concorrente espera a trava em vez de
        # falhar com "database is locked" ou reivindicar a mesma tarefa.
        self.db = sqlite3.connect(self.path, timeout=10.0)
        try:
            self._init_schema()
        except BaseException:
            self.db.close()  # nao vazar conexao de banco invalido
            raise

    def _init_schema(self) -> None:
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("PRAGMA busy_timeout=10000")
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        # Migração de bancos antigos (sem next_attempt_at).
        columns = {r[1] for r in self.db.execute("PRAGMA table_info(tasks)")}
        if "next_attempt_at" not in columns:
            self.db.execute("ALTER TABLE tasks ADD COLUMN next_attempt_at TEXT")
        # Migração approvals (bancos Fase 1 sem colunas de decisão).
        acols = {r[1] for r in self.db.execute("PRAGMA table_info(approvals)")}
        for name, ddl in {"payload_hash":"TEXT NOT NULL DEFAULT ''",
                          "decided_by":"TEXT NOT NULL DEFAULT ''",
                          "reason":"TEXT NOT NULL DEFAULT ''",
                          "retry_count":"INTEGER NOT NULL DEFAULT 0",
                          "expires_at":"TEXT"}.items():
            if name not in acols:
                self.db.execute(f"ALTER TABLE approvals ADD COLUMN {name} {ddl}")
        self.seed_agents()

    def close(self) -> None:
        self.db.close()

    def seed_agents(self) -> None:
        with self.db:
            self.db.executemany(
                "INSERT OR REPLACE INTO agents VALUES (?,?,?,?)",
                [(a.id, a.name, a.responsibility, json.dumps(a.capabilities)) for a in AGENTS],
            )

    def add_project(self, project: Project) -> None:
        project = _validate_project(project)
        existing = self.db.execute(
            "SELECT * FROM projects WHERE id=?", (project.id,)).fetchone()
        if existing is not None:
            if Project(**dict(existing)) == project:
                return  # idempotente: mesmo cadastro, nada muda
            raise ValueError(
                f"Projeto '{project.id}' já cadastrado com dados diferentes; "
                "recadastro divergente exige decisão explícita, não sobrescrita silenciosa.")
        with self.db:
            self.db.execute(
                "INSERT INTO projects VALUES (?,?,?,?,?,?,?)",
                (project.id, project.name, project.repository, project.authorized_branch,
                 project.local_path, project.test_command, project.build_command),
            )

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
        if not isinstance(kind, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", kind):
            raise ValueError(f"task.kind inválido: {kind!r}")
        if isinstance(max_attempts, bool) or not isinstance(max_attempts, int) \
                or not 1 <= max_attempts <= 20:
            raise ValueError("task.max_attempts deve ser inteiro entre 1 e 20")
        if payload is not None and not isinstance(payload, dict):
            raise ValueError("task.payload deve ser um objeto (dict)")
        try:
            payload_json = json.dumps(payload or {}, ensure_ascii=False, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"task.payload não serializável em JSON: {exc}") from exc
        if len(payload_json) > 65_536:
            raise ValueError("task.payload maior que 64 KiB serializado")
        deps: list[int] = []
        for dep in (depends_on or []):
            if isinstance(dep, bool) or not isinstance(dep, int):
                raise ValueError(f"task.depends_on inválido: {dep!r}")
            if dep not in deps:
                deps.append(dep)
        if idempotency_key is not None and (
                not isinstance(idempotency_key, str)
                or not idempotency_key.strip() or len(idempotency_key) > 200):
            raise ValueError("task.idempotency_key vazia ou maior que 200 caracteres")
        # Existência com erro nomeado (FK continua como rede de segurança).
        self.get_project(project_id)  # KeyError se não cadastrado
        if self.db.execute("SELECT 1 FROM agents WHERE id=?",
                           (agent_id,)).fetchone() is None:
            raise KeyError(f"Agente não cadastrado: {agent_id}")
        for dep in deps:
            # Dependência precisa preexistir: aresta só p/ tarefa mais antiga,
            # logo ciclo de dependências é impossível por construção.
            if self.db.execute("SELECT 1 FROM tasks WHERE id=?",
                               (dep,)).fetchone() is None:
                raise KeyError(f"Dependência não encontrada: {dep}")
        if idempotency_key:
            existing = self.db.execute(
                "SELECT * FROM tasks WHERE idempotency_key=?", (idempotency_key,)
            ).fetchone()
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
                return old.id
        now = _now()
        with self.db:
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
        return task_id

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
        if not isinstance(message, str) or not message.strip():
            raise ValueError("message vazia")
        if task_id is not None:
            self.get_task(task_id)  # KeyError: evento não aponta p/ o nada
        with self.db:
            self._event(task_id, level, message)

    def recover_interrupted(self, *, stale_after_minutes: int = 60) -> int:
        """Return stale running tasks to the queue without repeating done work."""
        if isinstance(stale_after_minutes, bool) \
                or not isinstance(stale_after_minutes, int) \
                or stale_after_minutes < 0:
            # Negativo poria o corte no futuro e "recuperaria" tarefa que
            # acabou de começar, duplicando execução em andamento.
            raise ValueError("stale_after_minutes deve ser inteiro >= 0")
        cutoff = (datetime.now(UTC) - timedelta(minutes=stale_after_minutes)).isoformat()
        with self.db:
            cursor = self.db.execute(
                """UPDATE tasks SET status='pending', started_at=NULL, next_attempt_at=NULL, updated_at=?
                   WHERE status='running' AND (started_at IS NULL OR started_at < ?)""",
                (_now(), cutoff),
            )
            count = cursor.rowcount
            if count:
                self._event(None, "warning", f"{count} tarefa(s) interrompida(s) recuperada(s).")
        return count

    def claim_next_task(self) -> Task | None:
        """Reivindicação atômica: um único UPDATE...RETURNING sob BEGIN IMMEDIATE.

        Antes era SELECT depois UPDATE em transações separadas: dois workers
        liam a mesma tarefa 'pending' e ambos a executavam. Agora a seleção,
        a troca de status e o incremento de attempts são uma operação só, e
        tarefas em backoff (next_attempt_at futuro) ficam fora da fila.
        """
        now = _now()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.db.execute(
                """UPDATE tasks
                   SET status='running', attempts=attempts+1,
                       started_at=?, updated_at=?, next_attempt_at=NULL
                   WHERE id = (
                     SELECT t.id FROM tasks t
                     WHERE t.status='pending' AND t.attempts < t.max_attempts
                       AND (t.next_attempt_at IS NULL OR t.next_attempt_at <= ?)
                       AND NOT EXISTS (
                         SELECT 1 FROM task_dependencies d
                         JOIN tasks dep ON dep.id=d.depends_on
                         WHERE d.task_id=t.id AND dep.status != 'done')
                     ORDER BY t.id LIMIT 1)
                     AND status='pending'
                   RETURNING *""",
                (now, now, now),
            ).fetchone()
            if row is None:
                self.db.execute("COMMIT")
                return None
            self._event(row["id"], "info", "Tarefa iniciada.")
            task = self._row_to_task(row)
            self.db.execute("COMMIT")
            return task
        except BaseException:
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

    def complete_task(self, task_id: int, result: dict) -> None:
        """Só running -> done, uma vez. Antes, tarefa pending virava done sem
        nunca ser reivindicada, done tinha a evidência (result) sobrescrita
        por uma segunda chamada e id inexistente era no-op silencioso."""
        if not isinstance(result, dict):
            raise ValueError("result deve ser um objeto (dict)")
        try:
            result_json = json.dumps(result, ensure_ascii=False, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"result não serializável em JSON: {exc}") from exc
        task = self.get_task(task_id)  # KeyError se não existe
        with self.db:
            cursor = self.db.execute(
                """UPDATE tasks SET status='done', result=?, error='',
                   next_attempt_at=NULL, updated_at=?
                   WHERE id=? AND status='running'""",
                (result_json, _now(), task_id),
            )
            if cursor.rowcount != 1:
                raise ValueError(
                    f"Tarefa {task_id} não está 'running' "
                    f"(está '{task.status.value}'); conclusão recusada.")
            self._event(task_id, "info", "Tarefa concluída com evidências registradas.")

    def fail_task(self, task_id: int, error: str, *,
                  backoff_seconds: int | None = None) -> TaskStatus:
        """Falha volta p/ fila só após backoff exponencial (None = automático).

        backoff_seconds explícito (ex.: 0) existe p/ testes e decisão manual;
        tarefa esgotada (failed) nunca ganha next_attempt_at.
        """
        if not isinstance(error, str) or not error.strip():
            raise ValueError("error vazio: falha sem evidência não é registrada")
        task = self.get_task(task_id)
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
                else max(0, int(backoff_seconds))
            if delay:
                next_attempt_at = (datetime.now(UTC) + timedelta(seconds=delay)).isoformat()
        with self.db:
            cursor = self.db.execute(
                """UPDATE tasks SET status=?, error=?, started_at=NULL,
                   next_attempt_at=?, updated_at=?
                   WHERE id=? AND status='running'""",
                (status.value, error, next_attempt_at, _now(), task_id),
            )
            if cursor.rowcount != 1:
                raise ValueError(f"Tarefa {task_id} mudou de estado; falha recusada.")
            self._event(task_id, "error", error)
        return status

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

    def add_report(self, project_id: str, title: str, body: str) -> int:
        self.get_project(project_id)  # KeyError: relatório não é órfão
        if not isinstance(title, str) or not title.strip() or len(title.strip()) > 200:
            raise ValueError("report.title vazio ou maior que 200 caracteres")
        if not isinstance(body, str) or len(body) > 1_000_000:
            raise ValueError("report.body deve ser texto de até 1.000.000 de caracteres")
        with self.db:
            cursor = self.db.execute(
                "INSERT INTO reports(project_id,title,body,created_at) VALUES (?,?,?,?)",
                (project_id, redact_text(title), redact_text(body), _now()),
            )
            return int(cursor.lastrowid)

    def status(self) -> dict:
        # status vira JSON da CLI e HTML do painel (compartilhável): linha
        # antiga/adulterada não pode vazar segredo cru. Contagem só aceita
        # status conhecido (chave livre era o vazamento do painel, que só
        # escapava HTML); texto livre sai redigido e com teto. O erro não
        # ecoa o valor culpado, que pode ser o próprio segredo.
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

        return {
            "projects": [p.__dict__ for p in self.list_projects()],
            "agents": clean(self.db.execute(
                "SELECT id,name,responsibility FROM agents ORDER BY name"),
                ("id", "name", "responsibility")),
            "tasks_by_status": counts("tasks", {s.value for s in TaskStatus}),
            "approvals_by_status": counts(
                "approvals", {s.value for s in ApprovalStatus}),
            "recent_events": clean(self.db.execute(
                "SELECT level,message,created_at FROM events ORDER BY id DESC LIMIT 20"),
                ("level", "message", "created_at")),
            "reports": clean(self.db.execute(
                "SELECT id,project_id,title,created_at FROM reports ORDER BY id DESC LIMIT 20"),
                ("project_id", "title", "created_at")),
        }
