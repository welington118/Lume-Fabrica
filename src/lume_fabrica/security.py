from __future__ import annotations

import base64
import hashlib
import os
import re
import stat
from pathlib import Path

# Comparação sempre normalizada (casefold + remoção de prefixos de ref):
# "MAIN", "refs/heads/main", "origin/Play" e "refs/remotes/origin/PLAY"
# são a mesma branch protegida e não podem escapar por grafia.
PROTECTED_BRANCHES = {"main", "master", "play"}
# Defesa em profundidade sobre texto de comando (não é parser de shell):
# cobre as grafias equivalentes mais comuns dos destrutivos conhecidos.
# "rm" recursivo+forçado e "git push/clean" forçado são detectados por
# análise de flags em assert_command_safe, pois regex única não cobre
# "-fr", "-r -f", "--recursive --force" nem "push -f" sem falso positivo.
DESTRUCTIVE_PATTERNS = (
    r"\bgit\s+reset\s+--hard\b",
    # (?-i:...) porque "-d" (delete seguro, só merged) != "-D" (forçado).
    r"(?-i:\bgit\s+branch\s+(?:-\w*D\b|--delete\s+--force\b|--force\s+--delete\b))",
    r"\bDROP\s+(?:TABLE|DATABASE|SCHEMA)\b",
    r"\bTRUNCATE\s+TABLE\b",
    r"\bmkfs(?:\.\w+)?\b",
    r"\bdd\b[^|;&]*\bof=/dev/(?:sd|hd|vd|nvme|mmcblk)",
    # Apagamento irreversivel sem rm: shred/srm/wipe destroem o
    # conteudo, truncate -s zera/encurta arquivo, find -exec rm e
    # xargs rm apagam em massa sem flag recursiva no rm. Leitura e
    # preparo seguem permitidos (find -name, truncate --help).
    r"(?:^|[|;&]\s*)(?:sudo\s+)?(?:shred|srm|wipe)\b",
    r"(?:^|[|;&]\s*)(?:sudo\s+)?truncate\b[^|;&\n]*(?:\s-s\b|--size[\s=])",
    r"\bfind\b[^|;&\n]*-exec(?:dir)?\s+(?:sudo\s+)?rm\b",
    r"\bxargs\b(?:\s+-\S+)*\s+(?:sudo\s+)?rm\b",
    # Permissao/propriedade recursiva em massa (chmod -R 777/000,
    # chown -R) nao tem volta simples; ajuste pontual segue permitido
    # (chmod +x script, chmod 644 arquivo).
    r"\b(?:chmod|chown|chgrp)\b[^|;&\n]*"
    r"(?:\s-[A-Za-z]*R(?=\s|$)|--recursive\b)",
    # Reescrita de historico e perda de refs sem push: rebase e
    # filter-branch/filter-repo reescrevem commits, remote remove/
    # set-url/rename/prune, tag -d, gc --prune e reflog expire apagam
    # o caminho de volta. Leitura segue permitida (tag -l, remote -v,
    # reflog) e rebase --abort/--continue (recuperacao) idem.
    r"\bgit(?:\s+(?:-C\s+\S+|-c\s+\S+|--(?:git-dir|work-tree)(?:=\S+|\s+\S+)))*"
    r"\s+rebase\b(?![^|;&\n]*--(?:abort|continue)\b)",
    r"\bgit(?:\s+(?:-C\s+\S+|-c\s+\S+|--(?:git-dir|work-tree)(?:=\S+|\s+\S+)))*"
    r"\s+(?:filter-branch|filter-repo)\b",
    r"\bgit(?:\s+(?:-C\s+\S+|-c\s+\S+|--(?:git-dir|work-tree)(?:=\S+|\s+\S+)))*"
    r"\s+remote\s+(?:remove|rm|set-url|rename|prune)\b",
    r"\bgit(?:\s+(?:-C\s+\S+|-c\s+\S+|--(?:git-dir|work-tree)(?:=\S+|\s+\S+)))*"
    r"\s+tag\b[^|;&\n]*(?:\s-[A-Za-z]*d(?=\s|$)|--delete\b)",
    r"\bgit(?:\s+(?:-C\s+\S+|-c\s+\S+|--(?:git-dir|work-tree)(?:=\S+|\s+\S+)))*"
    r"\s+gc\b[^|;&\n]*--prune\b",
    r"\bgit(?:\s+(?:-C\s+\S+|-c\s+\S+|--(?:git-dir|work-tree)(?:=\S+|\s+\S+)))*"
    r"\s+reflog\s+(?:expire|delete)\b",
    # Sistema/agendamento sem aprovacao: crontab -r apaga o
    # agendamento, systemctl stop/disable/mask derruba servico,
    # shutdown/reboot/poweroff/halt e kill -9 nao pedem confirmacao.
    # Leitura segue permitida (crontab -l, systemctl status).
    r"\bcrontab\s+-[A-Za-z]*r(?=\s|$)",
    r"\bsystemctl\b[^|;&\n]*\s(?:stop|disable|mask|kill|poweroff|reboot|halt)\b",
    r"\bservice\s+\S+\s+(?:stop|restart)\b",
    r"(?:^|[|;&]\s*)(?:sudo\s+)?(?:shutdown|reboot|poweroff|halt)\b",
    r"\b(?:kill|pkill|killall)\b[^|;&\n]*"
    r"(?:-9\b|-KILL\b|-SIGKILL\b|--signal[\s=]+(?:9|KILL|SIGKILL)\b"
    r"|-s\s*(?:9|KILL|SIGKILL)\b)",
    r"(?:^|[|;&]\s*)history\s+-c\b",
    # Banco/armazenamento destrutivo sem aprovacao: sonda 2026-12-22
    # provou "redis-cli FLUSHALL/FLUSHDB", "mongosh db.dropDatabase()/
    # db.users.drop()", SQL "TRUNCATE users" (sem TABLE) e "DELETE
    # FROM users" (sem WHERE), "rclone purge/delete/sync" (sync apaga
    # extras no destino), "aws s3 sync --delete", "gsutil/gcloud
    # storage rm", "firebase firestore:delete", "supabase db reset",
    # "prisma migrate reset", "rails db:drop", "manage.py flush" e
    # "alembic downgrade base" passando. Leitura e DELETE com WHERE
    # seguem permitidos. Mesma defesa sobre texto, nao parser de shell.
    r"\bredis-cli\b[^|;&\n]*\bFLUSH(?:ALL|DB)\b",
    r"\bdropDatabase\s*\(",
    r"\bdb\.[\w$]+\.drop\s*\(",
    r"\bdropCollection\s*\(",
    r"\bTRUNCATE\s+(?:TABLE\s+)?[\"`\w]",
    r"\bDELETE\s+FROM\s+[\"`\w.]+(?![^|;&\n]*\bWHERE\b)",
    r"(?:^|[|;&]\s*)rclone\s+(?:purge|delete|sync)\b",
    r"\baws\s+s3\s+sync\b[^|;&\n]*--delete\b",
    r"(?:^|[|;&]\s*)gsutil\s+(?:-m\s+)?rm\b",
    r"\bgcloud\s+storage\s+rm\b",
    r"\bfirebase\s+[\w-]+:delete\b",
    r"\bsupabase\s+db\s+reset\b",
    r"\bprisma\s+migrate\s+reset\b",
    r"\b(?:rails|rake)\s+db:(?:drop|reset)\b",
    r"\b(?:manage\.py|django-admin)\s+flush\b",
    r"\balembic\s+downgrade\s+base\b",
    r"(?:^|[|;&]\s*)bq\s+rm\b",
)

# Valores óbvios de exemplo/placeholder não são segredo real; sem este filtro
# o padrão genérico marcaria documentação e templates (falso positivo).
_PLACEHOLDER_RE = re.compile(
    r"(?i)^(x+|\*+|changeme|change-me|example|exemplo|placeholder|your[-_ ].*|"
    r"<[^>]*>|\$\{[^}]*\}|\{\{[^}]*\}\}|null|none|true|false|test|dummy|fake|"
    r"os\.environ.*|process\.env.*|getenv\(.*)$"
)

# Núcleo de nome de chave sensível, compartilhado por scan e redact p/
# não divergirem. Sonda 2026-12-31: chave prefixada (GITHUB_TOKEN,
# DB_PASSWORD, OPENAI_API_KEY, _authToken) escapava dos dois porque o
# \b antes do núcleo não casa após "_" e secret_key/encryption_key/
# signing_key/account_key não estavam na lista. O prefixo é qualquer
# identificador terminando no núcleo; "public_key"/"token_type"/
# "password_policy" não casam (sem núcleo no fim ou sem [:=] após ele).
_SECRET_KEY_CORE = (
    r"aws[_-]?secret[_-]?access[_-]?key|secret[_-]?access[_-]?key|"
    r"api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret|"
    r"session[_-]?token|shared[_-]?access[_-]?signature|secret[_-]?key|"
    r"encryption[_-]?key|signing[_-]?key|master[_-]?key|auth[_-]?key|"
    r"account[_-]?key|passphrase|credentials?|secret|password|passwd|pwd|"
    r"token|private[_-]?key")
_SECRET_KEY = r"[A-Za-z0-9_-]*?(?:" + _SECRET_KEY_CORE + r")"

_GENERIC_ASSIGNMENT = re.compile(
    # Valor entre aspas pode ter espaços e aspas escapadas (passphrase,
    # JSON); sem aspas, especiais (!@#) fazem parte do valor e wrappers
    # [(` de YAML/Markdown não escondem; bloco YAML |/> idem.
    r"(?i)(?<![A-Za-z0-9_-])[\"']?" + _SECRET_KEY + r"[\"']?\s*[:=]\s*"
    r"(?:[|>][+-]?[ \t]*\r?\n[ \t]+(\S{8,})"
    r"|\"((?:\\.|[^\"\\\n]){8,})\"|'((?:\\.|[^'\\\n]){8,})'"
    r"|[\[(`]?([^\s,;}\]\)\"'`&|]{12,}))"
)

SECRET_PATTERNS = (
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")),
    ("github-fine-grained-token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("gitlab-token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b")),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("stripe-live-key", re.compile(r"\b[rs]k_live_[A-Za-z0-9]{16,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    # Bearer em base64 (+/=) ou com ~ escapava pelo charset estreito.
    ("bearer-token", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9_\-.+/=~]{20,}")),
    # Credencial em URL/connection string: redact já cobria, scan não
    # (divergência). Usuário pode ser vazio (redis://:password@host) e a
    # senha pode conter "@" (vale o último @ antes de /, ? ou #).
    ("url-credential", re.compile(
        r"(?i)\b[a-z][a-z0-9+.-]*://[^/@\s:]*:"
        r"(?!(?:password|changeme|example|exemplo|placeholder)@)"
        r"[^/\s?#]{4,}@")),
    ("xml-secret", re.compile(
        r"(?is)<(password|passwd|api[_-]?key|secret|token|credentials?)>"
        r"\s*[^<\s][^<]{3,}?</\1>")),
    ("netrc-password", re.compile(
        r"(?i)\bmachine\s+\S+(?:\s+login\s+\S+)?\s+password\s+\S+")),
    ("basic-auth", re.compile(
        r"(?i)\bAuthorization\s*:\s*Basic\s+[A-Za-z0-9+/=]{8,}")),
    ("authorization-token", re.compile(
        r"(?i)\bAuthorization\s*:\s*(?:Token|ApiKey|Api-Key)\s+\S+")),
    # Cookie de sessao/autenticacao e credencial; cookie comum de
    # preferencia nao e achado (evita falso positivo em documentacao).
    ("session-cookie", re.compile(
        r"(?i)\b(?:Cookie|Set-Cookie)\s*:[^\n]*"
        r"\b(?:session|sessionid|auth|token|sid|jwt)[\w-]*=[^;\s]+")),
    ("ai-api-key", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b")),
    ("private-key", re.compile(
        r"(?i)-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|ENCRYPTED\s+|PGP\s+)?"
        r"PRIVATE\s+KEY(?:\s+BLOCK)?-----")),
)

# Arquivos sensíveis pelo nome, mesmo binários (keystore não tem texto legível,
# então varredura só de conteúdo nunca o detectaria).
SENSITIVE_FILENAMES = {"google-services.json", "credentials.json", "keystore.properties",
                       "signing.properties", "local.properties",
                       # Sonda 2026-12-31: estes escapavam pelo nome mesmo
                       # binários (id_rsa sem extensão, .npmrc com
                       # _authToken, secrets.yaml, kubeconfig...).
                       ".envrc", ".npmrc", ".pypirc", ".netrc",
                       ".git-credentials", "kubeconfig", "auth.json",
                       "credentials", "secrets.yaml", "secrets.yml",
                       "secrets.json", "secrets.toml"}
SENSITIVE_SUFFIXES = (".jks", ".keystore", ".p12", ".pfx", ".pem", ".key",
                      ".p8", ".ppk", ".kdbx", ".tfvars", ".tfstate",
                      ".ovpn", ".env")
MAX_SCAN_BYTES = 1_048_576  # teto por arquivo: nunca ler arquivo inteiro p/ memória


class PolicyError(RuntimeError):
    pass


def normalize_branch(branch: str) -> str:
    """Forma canônica p/ comparação: sem espaços, sem prefixo de ref, casefold."""
    if not isinstance(branch, str):
        # Sem ecoar o valor: entrada malformada pode embutir segredo.
        raise PolicyError("Branch inválida: deve ser texto.")
    name = branch.strip().strip("/")
    lowered = name.casefold()
    for prefix in ("refs/heads/", "refs/remotes/"):
        if lowered.startswith(prefix):
            name = name[len(prefix):]
            if prefix == "refs/remotes/" and "/" in name:
                # refs/remotes/<remote>/<branch>: descarta só o remote.
                name = name.split("/", 1)[1]
            break
    else:
        # "origin/main" (remote-tracking abreviado): só descarta o 1º segmento
        # p/ remotes convencionais e restante protegido — "feature/main" é
        # branch legítima distinta e não pode ser bloqueada. Remote com nome
        # customizado só é reconhecido na forma completa refs/remotes/<r>/main.
        if "/" in name:
            remote, rest = name.split("/", 1)
            if remote.casefold() in ("origin", "upstream") \
                    and rest.casefold() in PROTECTED_BRANCHES:
                name = rest
    return name.casefold()


def assert_branch_writable(branch: str) -> None:
    normalized = normalize_branch(branch)
    if not normalized:
        raise PolicyError("Branch vazia não é gravável.")
    if normalized in PROTECTED_BRANCHES:
        raise PolicyError(
            f"Branch protegida '{redact_text(branch)}' exige autorização expressa.")


# Destino implícito (ponto cego registrado na simulação da regra 3,
# 2026-12-22): "git push" sem refspec, "git push origin HEAD" e
# "git commit" escrevem na branch ATUAL, e "gh pr merge" escreve na
# base do PR — nenhum dos dois destinos está no texto do comando, logo
# a defesa textual não os vê. Este guarda recebe o destino conhecido
# do executor (branch atual / base do PR) e fecha o buraco:
# destino protegido OU desconhecido bloqueia (fail-closed), destino
# explícito não protegido no texto dispensa o contexto. Sem válvula
# geral: não há parâmetro `approved`; liberar operação aprovada é
# papel do chamador, via aprovação por operação
# (store.find_approved/consume_approval), nunca deste guarda.
_GIT_GLOBAL = (r"(?:\s+(?:-C\s+\S+|-c\s+\S+"
               r"|--(?:git-dir|work-tree)(?:=\S+|\s+\S+)))*")


def _require_known_unprotected(branch: str | None, what: str) -> None:
    if branch is None or not str(branch).strip():
        raise PolicyError(
            f"Destino implícito desconhecido ({what}): bloqueado até o "
            "executor informar a branch de destino.")
    if normalize_branch(branch) in PROTECTED_BRANCHES:
        raise PolicyError(
            f"Destino implícito é branch protegida "
            f"'{redact_text(branch)}' ({what}): exige autorização expressa.")


def assert_implicit_destination_safe(
        command: str, *, current_branch: str | None = None,
        pr_base: str | None = None) -> None:
    """Bloqueia escrita cujo destino não está no texto do comando.

    Cobre, por segmento: ``git push`` sem refspec ou com destino
    ``HEAD``/``@`` (destino = branch atual), ``git commit`` (destino =
    branch atual; ``--dry-run`` é leitura) e ``gh pr merge`` (destino
    = base do PR). Push com destino explícito não protegido passa sem
    contexto; destino explícito protegido continua com
    ``assert_command_safe``/``assert_branch_writable``.
    """
    if not isinstance(command, str) or not command.strip():
        raise PolicyError("Comando inválido: deve ser texto não vazio.")
    for segment in re.split(r"[|;&\n]+", command):
        push = re.search(r"\bgit" + _GIT_GLOBAL + r"\s+push\b(.*)$",
                         segment, flags=re.IGNORECASE)
        if push:
            if re.search(r"--(?:all|mirror|tags)\b", push.group(1)):
                # Empurra todas as branches/tags: inclui protegidas
                # qualquer que seja a branch atual.
                raise PolicyError(
                    "git push --all/--mirror/--tags inclui branches "
                    "protegidas: exige autorização expressa.")
            tokens = [t.strip("\"'") for t in push.group(1).split()
                      if not t.startswith("-")]
            # 1º token posicional é o remote; refspecs vêm depois.
            refspecs = tokens[1:] if tokens else []
            implicit = not refspecs or any(
                normalize_branch(r.rsplit(":", 1)[-1]) in ("head", "@")
                for r in refspecs)
            if implicit:
                _require_known_unprotected(current_branch, "git push")
            continue
        commit = re.search(r"\bgit" + _GIT_GLOBAL + r"\s+commit\b(.*)$",
                           segment, flags=re.IGNORECASE)
        if commit and "--dry-run" not in commit.group(1):
            _require_known_unprotected(current_branch, "git commit")
            continue
        if re.search(r"\bgh\s+pr\s+merge\b", segment, flags=re.IGNORECASE):
            _require_known_unprotected(pr_base, "gh pr merge")


def _flag_tokens(segment: str) -> tuple[set[str], set[str]]:
    """(flags curtas combinadas, flags longas) dos tokens de um segmento."""
    short: set[str] = set()
    long: set[str] = set()
    for parte in segment.split():
        parte = parte.strip("\"';")
        if parte == "--":
            break
        if parte.startswith("--"):
            long.add(parte[2:].split("=", 1)[0].casefold())
        elif re.fullmatch(r"-[A-Za-z]+", parte):
            short.update(parte[1:])
    return short, long


def _destructive_flag_use(command: str) -> bool:
    # Cada ocorrência de rm/git é avaliada só até o próximo separador,
    # p/ flags de outro comando na mesma linha não contaminarem a decisão.
    for match in re.finditer(r"\brm\b([^|;&\n]*)", command):
        short, long = _flag_tokens(match.group(1))
        recursive = bool(short & {"r", "R"}) or "recursive" in long
        force = "f" in short or "force" in long
        if recursive and force:
            return True
    # Opcoes globais do git (-C <path>, -c <k=v>, --git-dir=<path>) entre
    # "git" e o subcomando nao podem esconder push/clean forcado.
    git_global = r"(?:\s+(?:-C\s+\S+|-c\s+\S+|--(?:git-dir|work-tree)(?:=\S+|\s+\S+)))*"
    for match in re.finditer(
            r"\bgit" + git_global + r"\s+(push|clean)\b([^|;&\n]*)", command):
        short, long = _flag_tokens(match.group(2))
        if "f" in short or any(name.startswith("force") for name in long):
            return True
        if match.group(1) == "push":
            # Equivalentes de force/delete sem flag -f: refspec "+src:dst"
            # (force), ":dst" (apaga dst no remoto), "--mirror"/"--delete"
            # e destino protegido (main/master/PLAY) em qualquer grafia.
            # --all/--tags empurram todas as branches (inclusive main/
            # master/PLAY) ou tags (podem disparar release) sem nomear
            # destino: mesmo efeito proibido, grafia abrangente.
            if long & {"mirror", "delete", "all", "tags"} or "d" in short:
                return True
            for parte in match.group(2).split():
                parte = parte.strip("\"'")
                if parte.startswith("+"):
                    return True
                dst = parte.rsplit(":", 1)[-1] if ":" in parte else parte
                if ":" in parte and not parte.split(":", 1)[0].strip("+"):
                    return True  # ":branch" apaga a branch remota
                if normalize_branch(dst) in PROTECTED_BRANCHES:
                    return True
    # find -delete apaga recursivamente sem passar por rm.
    if re.search(r"\bfind\b[^|;&\n]*\s-delete\b", command):
        return True
    # update-ref -d apaga ref sem branch -D; update-ref direto numa
    # branch protegida a move sem passar por checkout/push.
    for match in re.finditer(
            r"\bgit" + git_global + r"\s+update-ref\b([^|;&\n]*)", command):
        tokens = [t.strip("\"'") for t in match.group(1).split()]
        if any(t in {"-d", "--delete"} for t in tokens):
            return True
        if any(normalize_branch(t) in PROTECTED_BRANCHES for t in tokens
               if not t.startswith("-")):
            return True
    # Mover/resetar branch protegida sem push: branch -f/--force,
    # branch -M/-C (mover/copiar forçado p/ destino protegido),
    # checkout -B/switch -C (recria a branch no HEAD atual) e
    # fetch com refspec p/ destino protegido (ex.: +main:main).
    # Equivalentes em branch isolada seguem permitidos.
    for match in re.finditer(
            r"\bgit" + git_global + r"\s+(branch|fetch)\b([^|;&\n]*)", command):
        sub, rest = match.group(1), match.group(2)
        tokens = [t.strip("\"'") for t in rest.split()]
        if sub == "fetch":
            for token in tokens:
                if ":" in token and normalize_branch(
                        token.rsplit(":", 1)[-1]) in PROTECTED_BRANCHES:
                    return True
            continue
        short, long = _flag_tokens(rest)
        positional = [t for t in tokens if not t.startswith("-")]
        if ("f" in short or "force" in long) and any(
                normalize_branch(t) in PROTECTED_BRANCHES
                for t in positional):
            return True
        if short & {"M", "C"} and positional and normalize_branch(
                positional[-1]) in PROTECTED_BRANCHES:
            return True
    # Descarte de trabalho sem reset --hard: checkout --/restore na
    # árvore e checkout/switch -f/--force sobrescrevem alterações
    # locais; stash clear/drop apaga o stash sem recuperação simples.
    # restore só --staged (desfaz o stage, mantém a árvore) e
    # checkout/switch de branch seguem permitidos.
    for match in re.finditer(
            r"\bgit" + git_global
            + r"\s+(checkout|switch|restore|stash)\b([^|;&\n]*)",
            command):
        sub, rest = match.group(1), match.group(2)
        tokens = [t.strip("\"'") for t in rest.split()]
        if sub in {"checkout", "switch"}:
            short, long = _flag_tokens(rest)
            if "f" in short or "force" in long:
                return True
            # -B (checkout)/-C (switch)/--force-create recriam a branch:
            # só bloqueia se o destino for protegido.
            reset_flag = "B" if sub == "checkout" else "C"
            for index, token in enumerate(tokens):
                name = None
                if re.fullmatch(r"-[A-Za-z]*" + reset_flag, token) \
                        and index + 1 < len(tokens):
                    name = tokens[index + 1]
                elif token.startswith("--force-create="):
                    name = token.split("=", 1)[1]
                elif token == "--force-create" and index + 1 < len(tokens):
                    name = tokens[index + 1]
                if name and normalize_branch(name) in PROTECTED_BRANCHES:
                    return True
        if sub == "checkout" and ("--" in tokens or "." in tokens):
            return True
        if sub == "restore":
            _short, long = _flag_tokens(rest)
            if "worktree" in long or not ({"staged"} & long or "S" in _short):
                return True
        if sub == "stash" and tokens and tokens[0] in {"clear", "drop"}:
            return True
    # Código remoto direto p/ shell (curl ... | sh): executa conteúdo
    # não revisado/não fixado, contra custo/origem controlados.
    if re.search(r"\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash)\b", command):
        return True
    return False


# Publicação/merge/secret sem autorização expressa: sonda 2026-12-22
# provou que "gh release create", "gh pr merge", "npm publish",
# "docker push", "firebase deploy" e "./gradlew publishRelease"
# passavam. Leitura/preparação local (release view, pr create --draft,
# npm pack, docker build, publishToMavenLocal) segue permitida.
# Mesma defesa sobre texto: não é parser de shell.
PUBLICATION_PATTERNS = (
    r"\bgh\s+release\s+(?:create|delete|upload)\b",
    r"\bgh\s+release\s+edit\b[^|;&\n]*--draft(?:=|\s+)false\b",
    r"\bgh\s+pr\s+merge\b",
    r"\bgh\s+repo\s+delete\b",
    r"\bgh\s+secret\s+(?:set|delete)\b",
    r"\bgh\s+api\b[^|;&\n]*(?:(?:-X|--method)[\s=]+DELETE\b|/merge\b)",
    r"\b(?:npm|pnpm|yarn)\s+(?:npm\s+)?publish\b",
    r"\b(?:twine\s+upload|cargo\s+publish|gem\s+push|poetry\s+publish|uv\s+publish)\b",
    r"\bdocker\s+push\b",
    r"\bdocker\s+buildx\s+build\b[^|;&\n]*--push\b",
    r"\bfirebase\s+(?:deploy\b|[\w:-]*deploy\b)",
    r"\bfastlane\s+(?:supply|deliver|pilot|upload_to_\w+)\b",
    r"\bgradle(?:w)?\b[^|;&\n]*\bpublish(?!ToMavenLocal\b)\w*",
    # Execução de workflow também exige autorização expressa (consome
    # minutos/segredos e pode publicar): run/rerun/enable/disable e o
    # endpoint de dispatch via API passavam sem aprovação.
    r"\bgh\s+workflow\s+(?:run|enable|disable)\b",
    r"\bgh\s+run\s+(?:rerun|cancel|delete)\b",
    r"\bgh\s+api\b[^|;&\n]*/dispatches\b",
    # Tornar repositório público é publicação; fechar PR/apagar issue
    # são escritas remotas destrutivas sem volta simples.
    r"\bgh\s+repo\s+edit\b[^|;&\n]*--visibility[\s=]+public\b",
    r"\bgh\s+repo\s+create\b[^|;&\n]*--public\b",
    r"\bgh\s+pr\s+close\b",
    r"\bgh\s+issue\s+delete\b",
    # Deploy/infra destrutiva tambem e publicacao/gasto sem volta
    # simples: sonda 2026-12-22 provou terraform apply/destroy,
    # kubectl delete/apply, helm upgrade, vercel --prod, fly/pulumi/
    # serverless deploy, aws s3 rm --recursive e gcloud/az delete
    # passando. Leitura/plan/preview/dry-run seguem permitidos.
    r"\b(?:terraform|tofu)\b(?:\s+-\S+)*\s+(?:apply|destroy)\b",
    r"\bkubectl\b[^|;&\n]*\bdelete\b",
    r"\bkubectl\b[^|;&\n]*\bapply\b(?![^|;&\n]*--dry-run\b)",
    r"\bhelm\b[^|;&\n]*\b(?:upgrade|install|uninstall|rollback)\b"
    r"(?![^|;&\n]*--dry-run\b)",
    r"\bvercel\b[^|;&\n]*(?:--prod\b|\bdeploy\b)",
    r"(?:^|[|;&]\s*)vercel\s*(?:$|[|;&])",
    r"\bnetlify\s+deploy\b",
    r"\b(?:fly|flyctl)\s+deploy\b",
    r"\brailway\s+up\b",
    r"\bpulumi\s+(?:up|destroy)\b",
    r"\b(?:serverless|sls)\s+(?:deploy|remove)\b",
    r"\beb\s+deploy\b",
    r"\bgcloud\b[^|;&\n]*\b(?:delete|deploy)\b",
    r"\baz\b[^|;&\n]*\bdelete\b",
    r"\baws\s+s3\s+rm\b",
    r"\baws\s+s3\s+rb\b",
    r"\baws\b[^|;&\n]*\b(?:delete-[\w-]+|terminate-instances)\b",
    # Ler/imprimir segredo ou enviar arquivo local p/ fora tambem
    # exige autorizacao: sonda 2026-12-22 provou "gh auth token",
    # "cat .env", "cat ~/.ssh/id_rsa", "printenv" (dump total),
    # "kubectl get secret -o yaml", "aws configure get
    # aws_secret_access_key", "curl --data-binary @.env", "scp .env
    # host:" e "nc host 4444 < .env" passando. Leitura comum segue
    # permitida ("cat README.md", "printenv HOME", "cat .env.example",
    # "kubectl get pods", "curl <url>" GET, "gh auth status").
    r"\bgh\s+auth\s+token\b",
    r"\bgcloud\s+auth\s+print-(?:access-)?token\b",
    r"\baz\s+account\s+get-access-token\b",
    r"\baws\s+configure\s+get\b[^|;&\n]*(?:secret|token|key|password)\b",
    r"\bkubectl\b[^|;&\n]*\b(?:get|describe)\s+secrets?\b",
    r"\bgit\s+credential\s+fill\b",
    # Dump de ambiente inteiro ou variavel sensivel nomeada.
    r"(?:^|[|;&]\s*)(?:printenv|env)\s*(?:$|[|;&])",
    r"\bprintenv\s+\w*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|CREDENTIAL)\w*\b",
    # Leitura direta de arquivo sensivel (mesma lista do scan).
    r"\b(?:cat|less|more|head|tail|base64|xxd|strings|od)\b[^|;&\n]*"
    r"(?:\.env(?!\.example\b)(?:\.[\w-]+)?\b|\.ssh/|\bid_(?:rsa|ed25519|ecdsa|dsa)\b"
    r"|\.aws/credentials\b|credentials\.json\b|google-services\.json\b"
    r"|service-account[\w-]*\.json\b|keystore\.properties\b"
    r"|[\w./~-]+\.(?:pem|key|jks|keystore|p12|pfx)\b)",
    # Upload de arquivo local (curl/wget) e copia de sensivel p/ remoto.
    r"\bcurl\b[^|;&\n]*(?:--data(?:-binary|-raw|-urlencode)?[\s=]+@|-d\s*@"
    r"|--form[\s=]+\S*=@|-F\s*\S*=@|--upload-file[\s=]+|-T\s+\S+)",
    r"\bwget\b[^|;&\n]*--post-file[\s=]+",
    r"\b(?:scp|rsync)\b[^|;&\n]*"
    r"(?:\.env(?!\.example\b)(?:\.[\w-]+)?\b|\.ssh/|\bid_(?:rsa|ed25519|ecdsa|dsa)\b"
    r"|credentials\.json\b|[\w./~-]+\.(?:pem|key|jks|keystore|p12|pfx)\b)",
    r"\b(?:nc|ncat|netcat)\b[^|;&\n]*<\s*\S+",
    # Escrita remota via gh tambem exige autorizacao por operacao:
    # sonda 2026-12-22 provou "gh api -X POST/PATCH/PUT", POST
    # implicito do "gh api -f", "gh pr create" (sem --draft)/comment/
    # review --approve, "gh issue create/comment/close", "gh gist
    # create", "gh codespace create/delete" (gasto), "gh ssh-key add",
    # "gh auth login/logout", "gh variable set", "gh extension
    # install", "gh label create/delete", "gh repo fork/rename/
    # archive" e "gh release edit --latest" passando. Leitura segue
    # permitida (list/view/status, "gh api" GET, "gh api -X GET -f"
    # de consulta) e "gh pr create --draft" segue como preparacao.
    r"\bgh\s+api\b[^|;&\n]*(?:-X|--method)[\s=]+(?:POST|PATCH|PUT)\b",
    r"\bgh\s+api\b(?![^|;&\n]*(?:-X|--method)[\s=]+GET\b)[^|;&\n]*"
    r"(?:\s-[fF]\s|\s--(?:raw-field|field|input)[\s=])",
    r"\bgh\s+pr\s+create\b(?![^|;&\n]*--draft\b)",
    r"\bgh\s+pr\s+(?:comment|review|edit|ready|reopen)\b",
    r"\bgh\s+issue\s+(?:create|comment|close|edit|reopen|transfer|pin|unpin|lock|unlock)\b",
    r"\bgh\s+gist\s+(?:create|edit|delete|rename)\b",
    r"\bgh\s+codespace\s+(?:create|delete|stop|rebuild|edit|cp)\b",
    r"\bgh\s+(?:ssh-key|gpg-key)\s+(?:add|delete)\b",
    r"\bgh\s+auth\s+(?:login|logout|refresh|setup-git|switch)\b",
    r"\bgh\s+variable\s+(?:set|delete)\b",
    r"\bgh\s+extension\s+(?:install|remove|upgrade|create)\b",
    r"\bgh\s+label\s+(?:create|edit|delete|clone)\b",
    r"\bgh\s+repo\s+(?:fork|rename|archive|unarchive)\b",
    r"\bgh\s+release\s+edit\b",
    # Instalacao global/de sistema e conteiner privilegiado tambem
    # exigem aprovacao: sonda 2026-12-22 provou "sudo apt-get
    # install", "brew/cargo/go/gem install", "npm install -g",
    # "pip install --user/<url>", "docker run --privileged/-v /:/host",
    # "docker system prune --volumes", "docker compose down -v" e
    # "make install" passando. Dependencia local do projeto e leitura
    # seguem permitidas ("pip install -r requirements.txt" em venv,
    # "npm install", "pip/npm/brew list", "docker ps/build",
    # "cargo/go build"). Mesma defesa sobre texto, nao parser de shell.
    r"(?:^|[|;&]\s*)(?:sudo|doas)\b",
    r"(?:^|[|;&]\s*)(?:sudo\s+)?(?:apt|apt-get|dnf|yum|zypper|apk|brew|snap|flatpak|choco|winget)\b"
    r"[^|;&\n]*\b(?:install|remove|purge|uninstall|upgrade|dist-upgrade)\b",
    r"(?:^|[|;&]\s*)(?:sudo\s+)?pacman\b[^|;&\n]*\s-[A-Za-z]*[SRU]\b",
    r"\b(?:pip|pip3)\s+install\b[^|;&\n]*"
    r"(?:--user\b|--break-system-packages\b|https?://|git\+)",
    r"(?:^|[|;&]\s*)(?:npm|pnpm|yarn)\s+(?:install|add|i)\b[^|;&\n]*"
    r"(?:\s-[A-Za-z]*g(?=\s|$)|--global\b)",
    r"(?:^|[|;&]\s*)(?:npm|pnpm|yarn)\s+global\s+(?:add|install)\b",
    r"\b(?:cargo|go|gem)\s+install\b",
    r"\bmake\b[^|;&\n]*(?<![\w-])install(?![\w-])",
    r"\b(?:docker|podman)\s+(?:system|volume|image|container|network|builder)\s+prune\b",
    r"\b(?:docker|podman)\s+volume\s+(?:rm|remove)\b",
    r"\b(?:docker|podman)(?:\s+compose|-compose)\s+down\b[^|;&\n]*"
    r"(?:\s-[A-Za-z]*v(?=\s|$)|--volumes\b)",
    r"\b(?:docker|podman)\s+run\b[^|;&\n]*"
    r"(?:--privileged\b|--cap-add[\s=]+ALL\b|--(?:pid|network|net)[\s=]+host\b"
    r"|(?:-v|--volume)[\s=]+/:(?:\s|$|/)|--mount[\s=]+\S*source=/[,\s])",
    # Persistencia/credencial sem aprovacao tambem exige autorizacao:
    # sonda 2026-12-22 provou "ssh-copy-id", escrita em
    # "~/.ssh/authorized_keys", "git config --global
    # credential.helper/core.hooksPath", "crontab -"/arquivo (instala
    # agendamento), "systemctl enable/start", escrita em
    # "~/.bashrc"/"~/.zshrc", "docker login", "aws configure set",
    # "npm config set ..._authToken", "gcloud config set", "at" e
    # "loginctl enable-linger" passando. Leitura segue permitida
    # ("git config --get/--list", "crontab -l", "systemctl status/
    # is-enabled", "cat ~/.bashrc", "docker login --help",
    # "aws configure list", "npm config get", "gcloud config list").
    # Mesma defesa sobre texto, nao parser de shell.
    r"\bssh-copy-id\b",
    r"(?:>>?|\btee\b[^|;&\n]*)\s*\S*authorized_keys\b",
    r"\bgit\s+config\b[^|;&\n]*--(?:global|system)\b"
    r"(?![^|;&\n]*--(?:get|get-all|get-regexp|list)\b)",
    r"\bgit\s+config\b[^|;&\n]*\b(?:credential\.helper|core\.hooksPath"
    r"|url\.\S+\.insteadOf|core\.sshCommand|protocol\.\w+\.allow)\b"
    r"(?![^|;&\n]*--(?:get|get-all|get-regexp|list)\b)",
    r"\bgit\s+credential(?:-store)?\s+(?:approve|store)\b",
    r"\bcrontab\s+(?!-[A-Za-z]*l(?:\s|$))\S",
    r"\bsystemctl\b[^|;&\n]*\s(?:enable|start|restart|reenable|link)\b",
    r"(?:>>?|\btee\b[^|;&\n]*)\s*\S*(?:\.bashrc|\.zshrc|\.bash_profile"
    r"|\.profile|config\.fish)\b",
    r"\b(?:docker|podman)\s+login\b(?![^|;&\n]*--help\b)",
    r"\baws\s+configure\s+set\b",
    r"\b(?:npm|pnpm|yarn)\s+config\s+set\b",
    r"\bgcloud\s+config\s+set\b",
    r"(?:^|[|;&]\s*)at\s+(?:now|\d|noon|midnight|tomorrow)\b",
    r"\bloginctl\s+enable-linger\b",
    # Execucao indireta/ofuscada sem aprovacao tambem exige
    # autorizacao: sonda 2026-12-22 provou codigo inline ("eval",
    # "bash/sh -c", "python3 -c", "perl/ruby/node/lua -e", "php -r",
    # "awk 'BEGIN{system(...)}'"), "source"/"." de script, decode
    # p/ arquivo ("base64 -d > x.sh", "xxd -r -p > x.sh") e
    # download+executar ("curl -o x.sh && bash x.sh") passando: o
    # texto interno escapa dos padroes acima. Script do projeto e
    # leitura seguem permitidos ("./gradlew test", "python3
    # script.py", "bash -n script.sh", "cat script.sh",
    # "mongosh --eval" de leitura). Mesma defesa sobre texto.
    r"(?:^|[|;&]\s*)(?:builtin\s+)?eval\b",
    r"\b(?:bash|sh|zsh|dash|ksh|fish)\s+-[A-Za-z]*c(?=\s|$)",
    r"\b(?:python|python3|perl|ruby|node|lua)\s+-[A-Za-z]*[ce](?=\s|$)",
    r"\bphp\s+-[A-Za-z]*r(?=\s|$)",
    r"\b(?:awk|gawk|mawk)\b[^|;&\n]*\bsystem\s*\(",
    r"(?:^|[|;&]\s*)(?:source|\.)\s+\S+",
    r"\b(?:base64\s+(?:-d|--decode)|xxd\s+-r|openssl\s+enc\s+-d)\b"
    r"[^|;&\n]*(?:>|\|)",
    r"\b(?:curl|wget)\b[^|;&\n]*(?:\s-[A-Za-z]*[oO]\b|--output)"
    r"[^\n]*[|;&]+\s*(?:bash|sh|zsh|python3?|perl|ruby|node)\b",
    # Exposicao de rede/tunel/shell remoto sem aprovacao tambem exige
    # autorizacao: sonda 2026-12-22 provou "ngrok http",
    # "cloudflared tunnel --url", "lt --port", "bore local",
    # "tailscale funnel/serve", "ssh -R/-L/-D" (tunel/proxy),
    # servidor em todas as interfaces ("python3 -m http.server" sem
    # --bind local, "--host 0.0.0.0", "php -S 0.0.0.0:...") e shell
    # reverso ("nc -e", "socat ... EXEC:", "/dev/tcp/") passando:
    # expoe servico/arquivo local p/ fora ou entrega shell a terceiro.
    # Servidor so em localhost e leitura seguem permitidos
    # ("--bind 127.0.0.1", "--host localhost", "php -S 127.0.0.1:...",
    # "ssh user@host", "tailscale status", "ngrok --help").
    # Mesma defesa sobre texto, nao parser de shell.
    r"\bngrok\s+(?:http|tcp|tls|start|tunnel)\b",
    r"\bcloudflared\s+tunnel\b",
    r"\b(?:lt|localtunnel)\b[^|;&\n]*(?:--port[=\s]|\s-p\s)",
    r"\bbore\s+local\b",
    r"\bfrpc\b(?![^|;&\n]*--help\b)",
    r"\bzrok\s+share\b",
    r"\btailscale\s+(?:funnel|serve)\b(?!\s+status\b)",
    # (?-i:...) porque "-l" (usuario) != "-L" (tunel local).
    r"(?-i:\bssh\b[^|;&\n]*\s-[A-Za-z]*[RLDW](?=[\s=\d]|$))",
    r"\bpython3?\s+-m\s+http\.server\b"
    r"(?![^|;&\n]*--bind[=\s]+(?:127\.0\.0\.1|localhost|::1)\b)",
    r"(?:--host|--hostname|--bind|-H)(?:=|\s+)"
    r"(?:0\.0\.0\.0|\[::\]|::|\*)(?::|\s|$)",
    r"\bphp\s+-S\s+(?!(?:127\.0\.0\.1|localhost|\[::1\]):)\S+:\d+",
    r"tcp://0\.0\.0\.0(?::|\s|$)",
    r"\b(?:nc|ncat|netcat)\b[^|;&\n]*"
    r"(?:\s-[A-Za-z]*[ec](?=\s|$)|--(?:exec|sh-exec|lua-exec)\b)",
    r"\bsocat\b[^|;&\n]*\b(?:EXEC|SYSTEM):",
    r"/dev/(?:tcp|udp)/",
    # Dispositivo Android/assinatura/release sem aprovacao tambem
    # exige autorizacao: sonda 2026-12-22 provou "adb install/
    # uninstall/root/remount/reboot", "adb shell pm uninstall/clear",
    # "adb shell settings put", "fastboot flash/erase/oem unlock",
    # "keytool -genkeypair" (cria chave de assinatura), "apksigner
    # sign"/"jarsigner" (assina APK), "./gradlew assembleRelease/
    # bundleRelease" (gera APK/AAB de producao) e "bundletool
    # build-apks --ks" passando. Leitura/debug seguem permitidos
    # ("adb devices", "adb shell getprop/pm list", "fastboot
    # devices/getvar", "./gradlew assembleDebug/test", "keytool
    # -list", "apksigner verify", "jarsigner -verify").
    # Mesma defesa sobre texto, nao parser de shell.
    r"\badb\b(?:\s+-\S+(?:\s+\S+)?)*\s+(?:install|uninstall|root|remount"
    r"|reboot|sideload)\b",
    r"\badb\b[^|;&\n]*\bshell\s+(?:pm\s+(?:uninstall|clear|disable|enable"
    r"|grant|revoke|set-home-activity|install|create-user|remove-user)"
    r"|settings\s+put|appops\s+set|svc\s+\w+\s+(?:enable|disable)"
    r"|device_policy|cmd\s+package\s+(?:uninstall|clear))\b",
    r"\bfastboot\b(?:\s+-\S+(?:\s+\S+)?)*\s+(?:flash|erase|format|boot"
    r"|update|oem|flashing)\b",
    r"\bkeytool\b[^|;&\n]*-(?:genkey|genkeypair|gencert|importcert"
    r"|delete|changealias|certreq)\b",
    r"\bapksigner\s+sign\b",
    r"\bjarsigner\b(?![^|;&\n]*-verify\b)",
    r"\bbundletool\b[^|;&\n]*\bbuild-apks\b[^|;&\n]*--ks(?:[=\s]|$)",
    r"\bgradle(?:w)?\b[^|;&\n]*\b(?:assemble|bundle|package|install)"
    r"\w*Release\b",
    # Administracao do sistema/privilegio sem aprovacao tambem exige
    # autorizacao: sonda 2026-12-22 provou "useradd/usermod -aG
    # sudo/userdel/passwd/visudo" (contas), "iptables -F/-A",
    # "ufw disable/allow", "nft flush", "firewall-cmd --add-port"
    # (firewall), "mount/umount/modprobe/insmod/sysctl -w" (kernel),
    # "setcap/chmod u+s/chmod 4755/chattr +i" (privilegio) e
    # "fdisk/parted mklabel/wipefs" (disco) passando — sem sudo,
    # porque o agente pode ja rodar como root. Leitura segue
    # permitida ("id/groups", "iptables -L/-S", "ufw status",
    # "nft list", "firewall-cmd --list-all/--state", "mount" sem
    # argumento, "lsmod", "sysctl <chave>" sem -w, "getcap",
    # "fdisk -l", "parted <disco> print", "chmod +x/644").
    # Mesma defesa sobre texto, nao parser de shell.
    r"(?:^|[|;&]\s*)(?:useradd|adduser|usermod|userdel|deluser"
    r"|groupadd|groupmod|groupdel|addgroup|visudo|vipw|vigr)\b",
    r"(?:^|[|;&]\s*)passwd\b(?![^|;&\n]*--(?:status|help)\b)"
    r"(?!\s+-[A-Za-z]*[Ssh](?=\s|$))",
    r"\b(?:iptables|ip6tables|ebtables|arptables)\b"
    r"(?![^|;&\n]*\s-[A-Za-z]*[LS](?=\s|$))"
    r"[^|;&\n]*\s-[A-Za-z]*[AFIDRPXZN](?=[\s=]|$)",
    r"\bnft\s+(?:add|delete|flush|insert|replace|create|destroy)\b",
    r"\bufw\s+(?:enable|disable|allow|deny|reject|limit|delete"
    r"|insert|reset|default|logging)\b",
    r"\bfirewall-cmd\b[^|;&\n]*--(?:add|remove|set|change|reload"
    r"|complete-reload|panic|new|delete)-?\w*",
    r"(?:^|[|;&]\s*)(?:mount|umount)\s+(?![|;&])(?!--help\b)\S",
    r"(?:^|[|;&]\s*)(?:modprobe|insmod|rmmod|depmod)\b",
    r"\bsysctl\b[^|;&\n]*(?:\s-[A-Za-z]*w(?=\s|$)|--write\b"
    r"|\s[\w.]+\s*=)",
    r"\bsetcap\b",
    r"\bchmod\b[^|;&\n]*(?:\s[ugoa]*\+[st]\b|\s[ugoa]*=[^|;&\s]*s"
    r"|\s[2467]\d{3}(?=\s|$))",
    r"\bchattr\s+[+-][a-zA-Z]*[ia]\b",
    r"\b(?:fdisk|sfdisk|cfdisk|gdisk|sgdisk)\b"
    r"(?![^|;&\n]*\s-[A-Za-z]*[lVp](?=\s|$))",
    r"\bparted\b[^|;&\n]*\b(?:mklabel|mkpart|rm|resizepart|set"
    r"|toggle|name|disk_set|disk_toggle)\b",
    r"(?:^|[|;&]\s*)(?:wipefs|blkdiscard|sgdisk)\b",
    # Comunicacao/escrita externa sem aprovacao tambem exige
    # autorizacao: sonda 2026-12-22 provou "curl -X POST/PUT/PATCH/
    # DELETE" e "curl -d <literal>" p/ webhook/API externa (Slack/
    # Discord/Telegram), "wget --post-data", "http/xh POST/DELETE"
    # (HTTPie), "git send-email", "mail/mutt -s" e
    # "sendmail/msmtp" passando — mensagem/escrita p/ terceiro sem
    # revisao. Leitura segue permitida ("curl <url>" GET, "curl -I",
    # "curl -X GET", "wget <url>", "http GET", "mail --help") e
    # escrita em localhost segue permitida (teste local do projeto:
    # "curl -X POST http://localhost:8000/..."). Webhook de
    # mensageria bloqueia em qualquer metodo (Telegram envia ate por
    # GET). Mesma defesa sobre texto, nao parser de shell.
    r"\bcurl\b(?![^|;&\n]*(?:localhost|127\.0\.0\.1|\[::1\]))"
    r"[^|;&\n]*(?:(?:-X|--request)[\s=]+(?:POST|PUT|PATCH|DELETE)\b"
    r"|\s-[A-Za-z]*d(?=[\s'\"{])|--data(?:-raw|-urlencode|-ascii)?[\s=]"
    r"|--json[\s=]|\s-[A-Za-z]*F(?=[\s'\"])|--form[\s=])",
    r"\bwget\b(?![^|;&\n]*(?:localhost|127\.0\.0\.1|\[::1\]))"
    r"[^|;&\n]*(?:--post-data[\s=]|--body-data[\s=]"
    r"|--method[\s=]+(?:POST|PUT|PATCH|DELETE)\b)",
    r"(?:^|[|;&]\s*)(?:http|https|xh)\s+(?:POST|PUT|PATCH|DELETE)\b"
    r"(?![^|;&\n]*(?:localhost|127\.0\.0\.1|\[::1\]))",
    r"(?:hooks\.slack\.com|discord(?:app)?\.com/api/webhooks"
    r"|api\.telegram\.org/bot[^/\s]+/send\w+"
    r"|chat\.googleapis\.com/v1/spaces/[^/\s]+/messages)",
    r"\bgit\s+send-email\b",
    r"(?:^|[|;&]\s*)(?:sendmail|msmtp|ssmtp)\b"
    r"(?![^|;&\n]*(?:--help|\s-b[ pv]\b))",
    r"(?:^|[|;&]\s*)(?:mail|mailx|mutt|neomutt)\b[^|;&\n]*"
    r"(?:\s-[A-Za-z]*s(?=\s)|[\w.+-]+@[\w-]+\.[\w.]+)",
    # Escrita fora do projeto (sistema/autostart) sem aprovacao tambem
    # exige autorizacao: sonda 2026-12-22 provou "echo x > /etc/...",
    # "cp/mv/install/ln ... /usr/local/bin/...", "tee /etc/...",
    # "mkdir/touch /etc|/boot/...", "tar -C /", "unzip -d /etc",
    # "rsync --delete build/ /var/www/" e escrita em
    # "~/.config/autostart/" passando — altera sistema/persistencia
    # fora do escopo do projeto. Leitura e escrita local seguem
    # permitidas ("cat /etc/hosts", "cp /etc/hosts copia.txt" — origem
    # sistema, destino local —, "cp build dist/", "tar -C build/",
    # "rsync -a build/ dist/" sem --delete, "echo x > /tmp/saida").
    # Mesma defesa sobre texto, nao parser de shell.
    r"(?:>>?|\btee\b[^|;&\n]*)\s*[\"']?"
    r"(?:/(?:etc|usr|var|opt|boot|bin|sbin|root)(?:/|\s|$)"
    r"|(?:~|\$HOME)/\.config/(?:autostart|systemd/user)/)",
    r"\b(?:cp|mv|install|ln)\b[^|;&\n]*\s[\"']?"
    r"(?:/(?:etc|usr|var|opt|boot|bin|sbin|root)(?:/[^\s|;&\"']*)?"
    r"|(?:~|\$HOME)/\.config/(?:autostart|systemd/user)/[^\s|;&\"']*)"
    r"[\"']?\s*(?:$|[|;&])",
    r"\b(?:mkdir|touch|chmod|chown|chgrp)\b[^|;&\n]*\s[\"']?"
    r"/(?:etc|usr|var|opt|boot|bin|sbin|root)(?:/|\s|$)",
    r"\b(?:sed|perl|ruby)\b[^|;&\n]*\s-[A-Za-z]*i\b[^|;&\n]*\s[\"']?"
    r"/(?:etc|usr|var|opt|boot|bin|sbin|root)/",
    r"\bdd\b[^|;&\n]*\bof=[\"']?"
    r"/(?:etc|usr|var|opt|boot|bin|sbin|root)/",
    r"\b(?:tar|bsdtar)\b[^|;&\n]*\s-C\s*[\"']?"
    r"(?:/(?:etc|usr|var|opt|boot|bin|sbin|root)?(?:/|\s|$))",
    r"\bunzip\b[^|;&\n]*\s-d\s*[\"']?"
    r"/(?:etc|usr|var|opt|boot|bin|sbin|root)?(?:/|\s|$)",
    r"\b7z\s+x\b[^|;&\n]*-o[\"']?"
    r"/(?:etc|usr|var|opt|boot|bin|sbin|root)(?:/|\s|$)",
    # rsync --delete apaga extras no destino (como rclone sync).
    r"\brsync\b[^|;&\n]*--delete(?:-\w+)?\b",
    # Ofensiva/captura/mineracao sem aprovacao tambem exige
    # autorizacao: sonda 2026-12-22 provou varredura externa
    # ("nmap -sS -A <alvo>", "masscan <rede>"), quebra de senha
    # ("hydra", "hashcat", "john --wordlist", "aircrack-ng"),
    # exploracao ("sqlmap --dump", "msfconsole", "netexec",
    # "impacket-secretsdump"), captura/intercepcao de trafego
    # ("tcpdump/tshark -i", "mitmproxy", "ettercap", "responder"),
    # mineracao ("xmrig", "minerd") e exaustao ("stress-ng --cpu",
    # fork bomb) passando — ataca terceiro, expoe trafego ou gasta
    # recurso sem revisao. Leitura/local seguem permitidos
    # ("nmap localhost", "--help", "john --list=formats",
    # "tshark/tcpdump -r <arquivo>" le captura ja existente).
    # Mesma defesa sobre texto, nao parser de shell.
    r"\bnmap\b(?![^|;&\n]*(?:localhost|127\.0\.0\.1|\[::1\]"
    r"|--help\b|\s-[hV](?=\s|$)|--version\b))[^|;&\n]*\S",
    r"\b(?:masscan|zmap)\b(?![^|;&\n]*(?:localhost|127\.0\.0\.1"
    r"|--help\b|--version\b))[^|;&\n]*\S",
    r"(?:^|[|;&]\s*)(?:hydra|medusa|ncrack|patator)\b"
    r"(?![^|;&\n]*(?:--help\b|\s-[hV](?=\s|$)))",
    r"\bhashcat\b(?![^|;&\n]*(?:--help\b|--version\b|\s-[hV](?=\s|$)))"
    r"[^|;&\n]*\S",
    r"(?:^|[|;&]\s*)john\b(?![^|;&\n]*(?:--help\b|--list\b|\s-[hV](?=\s|$)))"
    r"[^|;&\n]*\S",
    r"\b(?:aircrack-ng|airodump-ng|aireplay-ng)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bsqlmap\b(?![^|;&\n]*(?:--help\b|--version\b|\s-[hV](?=\s|$)))"
    r"[^|;&\n]*\S",
    r"\b(?:msfconsole|msfvenom|metasploit)\b(?![^|;&\n]*--help\b)",
    # nikto -h e host (nao help); wpscan -h e help.
    r"\bnikto\b(?![^|;&\n]*--help\b)[^|;&\n]*\S",
    r"\bwpscan\b(?![^|;&\n]*(?:--help\b|\s-h(?=\s|$)))[^|;&\n]*\S",
    r"\b(?:netexec|crackmapexec|nxc)\b(?![^|;&\n]*--help\b)"
    r"[^|;&\n]*\S",
    r"\bimpacket-\w+\b(?![^|;&\n]*--help\b)",
    r"\b(?:mimikatz|secretsdump\.py|psexec\.py|wmiexec\.py)\b",
    r"\b(?:tcpdump|tshark|dumpcap)\b[^|;&\n]*\s-[A-Za-z]*i(?=\s|$)",
    r"\b(?:mitmproxy|mitmdump|mitmweb|ettercap|bettercap)\b"
    r"(?![^|;&\n]*--help\b)",
    r"(?:^|[|;&]\s*)responder(?:\.py)?\b(?![^|;&\n]*--help\b)",
    r"\b(?:xmrig|minerd|cpuminer|ethminer|nbminer|t-rex|gminer)\b"
    r"(?![^|;&\n]*(?:--help\b|--version\b))",
    r"\bstress(?:-ng)?\b[^|;&\n]*--(?:cpu|vm|io|hdd|fork)\b",
    # Fork bomb classica ":(){ :|:& };:" (nome pode variar).
    r"(?:^|[|;&]\s*)[\w:]+\s*\(\s*\)\s*\{[^}]*\|[^}]*&[^}]*\}\s*;",
    # Concessao de acesso/identidade sem aprovacao tambem exige
    # autorizacao: sonda 2026-12-22 provou IAM AWS ("aws iam
    # create-user/attach-user-policy/create-access-key",
    # "aws s3api put-bucket-policy"), gcloud/az
    # ("add-iam-policy-binding", "iam service-accounts keys create",
    # "az role assignment create", "az ad sp create-for-rbac"),
    # kubectl ("create clusterrolebinding/serviceaccount/secret/
    # token"), banco ("GRANT ... TO", "CREATE/ALTER USER",
    # "db.createUser(", "redis-cli ACL SETUSER") e geracao de chave
    # SSH ("ssh-keygen -t ed25519") passando — cria credencial ou
    # concede privilegio a terceiro sem revisao. Leitura segue
    # permitida ("aws iam list-users/get-user",
    # "gcloud projects get-iam-policy", "az role assignment list",
    # "kubectl get ...", "SELECT 1", "ssh-keygen -l/--help").
    # Mesma defesa sobre texto, nao parser de shell.
    r"\baws\s+iam\s+(?:create|attach|detach|put|delete|add|remove"
    r"|update|set|deactivate|tag|untag)-[\w-]+\b",
    r"\baws\s+s3api\s+put-(?:bucket|object)-(?:policy|acl)\b",
    r"\bgcloud\b[^|;&\n]*\b(?:add-iam-policy-binding"
    r"|remove-iam-policy-binding|set-iam-policy)\b",
    r"\bgcloud\s+iam\s+(?:service-accounts\s+(?:create|delete"
    r"|keys\s+(?:create|delete))|roles\s+(?:create|update|delete))\b",
    r"\baz\s+role\s+assignment\s+(?:create|delete|update)\b",
    r"\baz\s+ad\s+(?:sp\s+(?:create-for-rbac|credential\s+reset)"
    r"|user\s+(?:create|delete|update)|group\s+member\s+add)\b",
    r"\bkubectl\b[^|;&\n]*\bcreate\s+(?:clusterrolebinding"
    r"|rolebinding|serviceaccount|secret|token)\b",
    r"\bGRANT\b[^|;&\n]*\bTO\b",
    r"\bREVOKE\b[^|;&\n]*\bFROM\b",
    r"\b(?:CREATE|ALTER|DROP)\s+(?:USER|ROLE)\b",
    r"\b(?:createUser|updateUser|grantRolesToUser"
    r"|revokeRolesFromUser)\s*\(",
    r"\bredis-cli\b[^|;&\n]*\bACL\s+(?:SETUSER|DELUSER)\b",
    # (?-i:...) porque "-f" (arquivo de destino) != "-F" (busca host).
    r"\bssh-keygen\b(?![^|;&\n]*(?:--help\b|(?-i:\s-[lyF])(?=\s|$)))",
    # Deploy/destruicao de infra equivalentes sem aprovacao: sonda
    # 2026-12-22 provou ansible-playbook (aplica em hosts reais),
    # vagrant/minikube/kind destroy/delete, sam/cdk/wrangler deploy
    # (e cdk/sam destroy/delete), az webapp up, argocd app sync,
    # flux reconcile, heroku apps:destroy/ps:scale|stop|restart,
    # mutacao kubectl (scale/drain/rollout restart|undo/set/patch/
    # edit) e nerdctl volume rm/prune passando — equivalentes aos
    # terraform/kubectl delete/docker ja bloqueados. Leitura/preparo
    # seguem permitidos (ansible --check/--syntax-check, cdk synth/
    # diff, sam build/validate, kubectl get/rollout status|history).
    # Mesma defesa sobre texto, nao parser de shell.
    r"\bansible-playbook\b(?![^|;&\n]*(?:--check\b|--syntax-check\b"
    r"|--list-(?:hosts|tasks|tags)\b|--help\b))[^|;&\n]*\S",
    r"\bansible\b[^|;&\n]*\s-m\s*(?:shell|command|raw)\b",
    r"\bvagrant\s+destroy\b",
    r"\bminikube\s+delete\b",
    r"\bkind\s+delete\s+cluster\b",
    r"\bsam\s+(?:deploy|delete)\b",
    r"\bcdk\s+(?:deploy|destroy)\b",
    r"\bwrangler\s+(?:deploy|publish|delete)\b",
    r"\baz\s+webapp\s+up\b",
    r"\bargocd\s+app\s+(?:sync|delete)\b",
    r"\bflux\s+(?:reconcile|delete)\b",
    r"\bheroku\s+(?:apps:destroy|ps:(?:scale|stop|restart|kill))\b",
    r"\bkubectl\b[^|;&\n]*\b(?:scale|drain|patch|edit)\b",
    r"\bkubectl\b[^|;&\n]*\brollout\s+(?:restart|undo)\b",
    r"\bkubectl\b[^|;&\n]*\bset\s+(?:image|env|resources|selector"
    r"|serviceaccount|subject)\b",
    r"\bnerdctl\s+(?:volume\s+(?:rm|prune)|system\s+prune)\b",
    # Deploy/execucao remota por ferramenta alternativa sem aprovacao:
    # sonda 2026-12-22 provou "fab deploy", "cap production deploy",
    # "mina deploy", "kamal deploy/app exec", "sshpass ... ssh host
    # <cmd>", "mosh host -- <cmd>" e "kubectl run" (cria pod) passando
    # — aplica/executa em host ou cluster real so por trocar a CLI do
    # ansible/ssh ja bloqueados. Listagem/leitura seguem permitidas
    # ("fab --list/-l", "cap -T", "mina tasks", "kamal version/logs",
    # "mosh host" sem comando, "kubectl run --dry-run", "--help").
    r"\bfab\b(?![^|;&\n]*(?:--list\b|--help\b|(?-i:\s-[lh])(?=\s|$)))"
    r"[^|;&\n]*\s(?!-)[\w][\w:.-]*",
    r"\bcap\b(?![^|;&\n]*(?:--tasks\b|--help\b|(?-i:\s-T)(?=\s|$)))"
    r"[^|;&\n]*\s(?!-)[\w][\w:.-]*",
    r"\bmina\b(?![^|;&\n]*(?:--help\b|\btasks\b))"
    r"[^|;&\n]*\s(?!-)[\w][\w:.-]*",
    r"\bkamal\s+(?:deploy|setup|redeploy|rollback|remove)\b",
    r"\bkamal\s+app\s+(?:exec|boot|start|stop|restart|remove)\b",
    r"\bkamal\s+(?:accessory\s+(?:boot|start|stop|restart|remove)"
    r"|server\s+bootstrap)\b",
    r"\bsshpass\b[^|;&\n]*\bssh\b(?:\s+-\w+(?:\s+\S+)?)*\s+\S+\s+\S",
    r"\bmosh\b[^|;&\n]*\s--\s*\S",
    r"\bkubectl\b[^|;&\n]*(?<![\w-])run\b"
    r"(?![^|;&\n]*(?:--dry-run\b|--help\b))",
    # Criacao/inicio de recurso pago na nuvem sem aprovacao: sonda
    # 2026-12-22 provou "aws ec2 run-instances", "aws rds
    # create-db-instance", "aws lambda create-function", "gcloud
    # compute/sql instances create", "az vm/aks create", "doctl
    # compute droplet create", "hcloud server create",
    # "linode-cli linodes create" e "vultr-cli instance create"
    # passando — gera gasto recorrente contra a regra de custo 0,
    # mesmo sem deploy/publicacao. Leitura segue permitida
    # (describe/list/get/show). Mesma defesa sobre texto.
    r"\baws\s+[\w-]+\s+(?:create|run|start|launch|allocate|purchase)"
    r"-[\w-]+\b",
    r"\baws\s+cloudformation\s+(?:create-stack|deploy)\b",
    r"\bgcloud\b[^|;&\n]*\b(?:create|start)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\baz\b[^|;&\n]*\bcreate\b(?![^|;&\n]*--help\b)",
    r"\baz\s+(?:vm|aks|webapp|functionapp)\s+start\b",
    r"\b(?:doctl|hcloud|linode-cli|vultr-cli|openstack)\b[^|;&\n]*"
    r"\bcreate\b(?![^|;&\n]*--help\b)",
    r"\boci\b[^|;&\n]*\b(?:launch|create)\b"
    r"(?![^|;&\n]*--help\b)",
    # Dump/restore de banco remoto sem aprovacao: sonda 2026-12-22
    # provou "pg_dump/mysqldump -h <host>", "mongodump --uri
    # mongodb://<host>", "redis-cli -h <host> --rdb" (exfiltra base
    # inteira), "pg_restore -h <host>", "mongorestore --drop",
    # "mysql/psql -h <host> < backup.sql" (sobrescreve base remota)
    # e "sqlite3 app.db .restore" passando. Dump/restore local de
    # desenvolvimento e leitura seguem permitidos ("pg_dump
    # localdev", "pg_dump -h localhost", "mongodump --db localdev",
    # "pg_restore -d localdev", "psql -c 'SELECT 1'", "--help").
    # Mesma defesa sobre texto, nao parser de shell.
    r"\b(?:pg_dump|pg_dumpall|mysqldump|mariadb-dump|mongodump)\b"
    r"(?![^|;&\n]*(?:localhost|127\.0\.0\.1|\[::1\]|--help\b))"
    r"[^|;&\n]*(?:\s-h\s+\S+|--host[=\s]|\s--uri[=\s]|://[^\s/]+)",
    r"\bredis-cli\b(?![^|;&\n]*(?:localhost|127\.0\.0\.1|\[::1\]))"
    r"[^|;&\n]*--rdb\b[^|;&\n]*(?:\s-h\s+\S+|--host[=\s]|\s-u\s+\S+)",
    r"\bredis-cli\b(?![^|;&\n]*(?:localhost|127\.0\.0\.1|\[::1\]))"
    r"[^|;&\n]*(?:\s-h\s+\S+|--host[=\s]|\s-u\s+\S+)[^|;&\n]*--rdb\b",
    r"\b(?:pg_restore|mongorestore)\b"
    r"(?![^|;&\n]*(?:localhost|127\.0\.0\.1|\[::1\]|--help\b))"
    r"[^|;&\n]*(?:\s-h\s+\S+|--host[=\s]|\s--uri[=\s]|://[^\s/]+"
    r"|--drop\b|--clean\b|\s-[A-Za-z]*c(?=\s|$))",
    r"\b(?:psql|mysql|mariadb)\b"
    r"(?![^|;&\n]*(?:localhost|127\.0\.0\.1|\[::1\]))"
    r"[^|;&\n]*(?:\s-h\s+\S+|--host[=\s]|://[^\s/]+)"
    r"[^|;&\n]*(?:<\s*\S+|\s-f\s+\S+|--file[=\s]|\bsource\s+\S+)",
    r"\bsqlite3\b[^|;&\n]*\.restore\b",
    # Cobranca/pagamento/assinatura sem aprovacao: sonda 2026-12-22
    # provou "stripe charges/payment_intents/subscriptions create",
    # "stripe invoices pay", "stripe refunds create" e "stripe
    # checkout sessions create" passando — move dinheiro de verdade
    # contra a regra de custo 0, mesmo sem deploy/publicacao.
    # "stripe login"/"config --set" persistem credencial (como
    # "docker login"). Leitura e desenvolvimento local seguem
    # permitidos ("list/retrieve/search", "stripe listen" p/
    # localhost, "stripe trigger" de evento de teste, "--help").
    # Mesma defesa sobre texto, nao parser de shell.
    r"\bstripe\s+(?:charges|payment_intents|payment_links|subscriptions"
    r"|subscription_schedules|invoices|refunds|payouts|transfers|topups"
    r"|checkout\s+sessions|billing\s+portal\s+sessions)\s+"
    r"(?:create|confirm|capture|pay|finalize|send|cancel|update|delete)\b",
    r"\bstripe\s+(?:login|logout)\b(?![^|;&\n]*--help\b)",
    r"\bstripe\s+config\b[^|;&\n]*--set\b",
    # Retirada/transferencia de pacote publicado sem aprovacao: sonda
    # 2026-12-22 provou "npm unpublish/deprecate", "npm owner
    # add/rm", "npm access grant/revoke", "npm dist-tag add latest",
    # "cargo yank", "cargo owner --add/--remove", "gem yank",
    # "gem owner --add/--remove" e "nuget delete" passando — apaga/
    # deprecia versao que terceiros usam ou transfere a propriedade
    # do pacote sem revisao, equivalente inverso do publish ja
    # bloqueado. Leitura segue permitida ("npm view/owner ls",
    # "cargo search", "gem list", "--help"). Mesma defesa sobre texto.
    r"\b(?:npm|pnpm|yarn)\s+(?:unpublish|deprecate)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bnpm\s+owner\s+(?:add|rm|remove)\b(?![^|;&\n]*--help\b)",
    r"\bnpm\s+access\s+(?:grant|revoke|set)\b(?![^|;&\n]*--help\b)",
    r"\bnpm\s+dist-tag\s+(?:add|rm|remove)\b(?![^|;&\n]*--help\b)",
    r"\bcargo\s+yank\b(?![^|;&\n]*--help\b)",
    r"\bcargo\s+owner\b[^|;&\n]*--(?:add|remove)\b",
    r"\bgem\s+yank\b(?![^|;&\n]*--help\b)",
    r"\bgem\s+owner\b[^|;&\n]*--(?:add|remove)\b",
    r"\b(?:dotnet\s+)?nuget\s+delete\b(?![^|;&\n]*--help\b)",
    # Publicacao mobile fora do fastlane supply/deliver/pilot ja
    # bloqueado: sonda 2026-12-22 provou "eas submit/update",
    # "eas build" na nuvem (consome quota/gasto; --local segue
    # permitido), "eas secret create/credentials/channel create",
    # "xcrun altool --upload-app/--notarize-app", "notarytool
    # submit", "appcenter distribute/codepush release",
    # "firebase appdistribution:distribute" e "fastlane
    # match/pem/sigh" (certificados/assinatura) passando — publica
    # APK/IPA ou OTA sem revisao, contra a regra de nao publicar
    # APK/release sem autorizacao. Leitura segue permitida
    # ("eas whoami/build:list/update:list", "altool --list-apps",
    # "fastlane lanes", "--help"). Mesma defesa sobre texto.
    r"\beas\s+(?:submit|update)(?![\w:-])(?![^|;&\n]*--help\b)",
    r"\beas\s+build(?![\w:-])(?![^|;&\n]*(?:--local\b|--help\b))",
    r"\beas\s+(?:secret:(?:create|delete)|credentials\b"
    r"|channel:(?:create|edit|delete))(?![^|;&\n]*--help\b)",
    r"\b(?:xcrun\s+)?altool\b[^|;&\n]*--(?:upload-app|notarize-app)\b",
    r"\b(?:xcrun\s+)?notarytool\s+submit\b(?![^|;&\n]*--help\b)",
    r"\bappcenter\s+(?:distribute\s+release|codepush\s+release"
    r"[\w-]*)\b(?![^|;&\n]*--help\b)",
    r"\bfirebase\s+appdistribution:distribute\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bfastlane\s+(?:match|pem|sigh|cert)\b"
    r"(?![^|;&\n]*--help\b)",
    # Hospedeiro git fora do gh ja bloqueado: sonda 2026-12-22 provou
    # "glab mr merge/approve/close", "glab release create/delete",
    # "glab mr create" (sem --draft/--wip), "glab issue
    # create/close/comment", "glab ci run/retry/cancel" (workflow),
    # "glab repo delete/archive", "glab auth login/logout",
    # "glab variable set/delete", "glab snippet create" (gist),
    # "tea pr merge/close/create", "tea releases create/delete",
    # "tea issues create/close/comment", "tea login add/delete" e
    # "hub pull-request/release create" passando — merge/release/
    # escrita remota sem revisao so por trocar a CLI. Leitura segue
    # permitida ("glab mr list/view", "tea pr list", "--help") e
    # MR/PR draft segue preparacao, como no gh. Mesma defesa texto.
    r"\bglab\s+mr\s+(?:merge|approve|close|reopen|delete|note)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bglab\s+mr\s+create\b"
    r"(?![^|;&\n]*(?:--draft\b|--wip\b|--help\b))",
    r"\bglab\s+release\s+(?:create|delete|upload|edit)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bglab\s+issue\s+(?:create|close|reopen|delete|note|comment)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bglab\s+ci\s+(?:run|retry|cancel|delete|trigger)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bglab\s+repo\s+(?:delete|archive|fork|rename|transfer)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bglab\s+auth\s+(?:login|logout)\b(?![^|;&\n]*--help\b)",
    r"\bglab\s+(?:variable|secret)\s+(?:set|delete|update)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bglab\s+(?:snippet|label|schedule)\s+(?:create|delete|update)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\btea\s+(?:pr|pulls?)\s+(?:merge|close|reopen|approve|reject)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\btea\s+(?:pr|pulls?)\s+create\b"
    r"(?![^|;&\n]*(?:--draft\b|--wip\b|--help\b))",
    r"\btea\s+releases?\s+(?:create|delete|edit)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\btea\s+issues?\s+(?:create|close|reopen|comment|delete)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\btea\s+login\s+(?:add|delete|default)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bhub\s+(?:pull-request|fork)\b(?![^|;&\n]*--help\b)",
    r"\bhub\s+release\s+(?:create|delete|edit)\b"
    r"(?![^|;&\n]*--help\b)",
    # Publicacao em registro/artefato fora do docker push ja
    # bloqueado: sonda 2026-12-22 provou "podman/buildah/nerdctl
    # push", "skopeo copy/delete", "crane copy/push/delete",
    # "regctl image copy/delete", "oras push", "helm push",
    # "jfrog rt upload/delete/move", "docker manifest push",
    # "docker buildx imagetools create" e "pack build --publish"
    # passando — publica imagem/artefato ou apaga do registro sem
    # revisao so por trocar a CLI. Leitura/download seguem permitidos
    # ("podman images/pull", "skopeo inspect/list-tags", "crane
    # ls/manifest", "oras discover/fetch", "helm show/package",
    # "jfrog rt search/download", "--help"). Mesma defesa sobre texto.
    r"\b(?:podman|buildah|nerdctl)\s+(?:manifest\s+)?push\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bskopeo\s+(?:copy|delete|sync)\b(?![^|;&\n]*--help\b)",
    r"\bcrane\s+(?:copy|push|delete|mutate|tag)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bregctl\s+(?:image|tag)\s+(?:copy|delete|rm)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\boras\s+(?:push|cp|tag)\b(?![^|;&\n]*--help\b)",
    r"\bhelm\s+push\b(?![^|;&\n]*--help\b)",
    r"\b(?:jfrog|jf)\s+rt\s+(?:upload|u|delete|del|move|mv|copy|cp)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bdocker\s+manifest\s+push\b(?![^|;&\n]*--help\b)",
    r"\bdocker\s+buildx\s+imagetools\s+create\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bpack\s+build\b[^|;&\n]*--publish\b",
    # Mutacao DNS/dominio sem aprovacao: sonda 2026-12-22 provou
    # "aws route53 change-resource-record-sets", registro/
    # transferencia/renovacao de dominio (gasto) via route53domains,
    # "gcloud dns record-sets update/import/transaction execute",
    # "az network dns record-set ... add-record", "flarectl dns/zone
    # create" e "hcloud zone rrset add-records" passando — aponta
    # dominio real p/ outro destino ou cobra registro sem revisao.
    # Leitura segue permitida ("list-*/list/show", "dig", "nslookup",
    # "--help"). Mesma defesa sobre texto, nao parser de shell.
    r"\baws\s+route53\s+(?:change-resource-record-sets"
    r"|create-hosted-zone|delete-hosted-zone|update-hosted-zone-\w+)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\baws\s+route53domains\s+(?:register-domain|transfer-domain"
    r"|renew-domain|delete-domain|update-domain-\w+"
    r"|disable-domain-\w+|enable-domain-\w+)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bgcloud\s+dns\s+(?:record-sets\s+(?:create|update|delete"
    r"|import|transaction\s+execute)|managed-zones\s+"
    r"(?:create|delete|update)|policies\s+(?:create|delete|update))\b"
    r"(?![^|;&\n]*--help\b)",
    r"\baz\s+network\s+dns\b[^|;&\n]*\b(?:add-record|remove-record"
    r"|create|delete|update)\b(?![^|;&\n]*--help\b)",
    r"\bdoctl\s+compute\s+domain\s+(?:records\s+)?"
    r"(?:create|update|delete)\b(?![^|;&\n]*--help\b)",
    r"\bflarectl\s+(?:dns|zone)\s+(?:create|update|delete)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bhcloud\s+zone\s+(?:create|delete|update"
    r"|rrset\s+(?:create|delete|update|add-records|remove-records"
    r"|set-records))\b(?![^|;&\n]*--help\b)",
    r"\blinode-cli\s+domains\s+(?:create|update|delete"
    r"|records-create|records-update|records-delete)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bvultr-cli\s+dns\s+(?:create|delete|update"
    r"|record\s+(?:create|delete|update))\b"
    r"(?![^|;&\n]*--help\b)",
    # Upload p/ armazenamento em nuvem sem aprovacao: sonda
    # 2026-12-22 provou "aws s3 cp/sync/mv <local> s3://...",
    # "aws s3api put-object", "gsutil cp/rsync <local> gs://...",
    # "gcloud storage cp/rsync", "az storage blob upload(-batch)",
    # "azcopy copy <local> https://...", "rclone copy/move <local>
    # remoto:..." e "mc cp/mirror <local> alias/bucket" passando —
    # publica/exfiltra arquivo p/ bucket remoto (e pode custar)
    # sem revisao; o delete remoto ja era bloqueado, o upload nao.
    # Download/leitura e copia local seguem permitidos ("aws s3
    # cp s3://... ./", "gsutil cp gs://... ./", "az storage blob
    # download/list", "rclone copy dist/ backup-local/", "--help").
    # Mesma defesa sobre texto, nao parser de shell.
    r"\baws\s+s3\s+(?:cp|sync|mv)\s+(?:--[\w-]+(?:=\S+)?\s+)*"
    r"(?!s3://)\S+[^|;&\n]*\ss3://(?![^|;&\n]*--help\b)",
    r"\baws\s+s3api\s+(?:put-object|upload-part|"
    r"create-multipart-upload)\b(?![^|;&\n]*--help\b)",
    r"\bgsutil\s+(?:-\w+\s+)*(?:cp|rsync|mv)\s+(?:-\w+\s+)*"
    r"(?!gs://)\S+[^|;&\n]*\sgs://(?![^|;&\n]*--help\b)",
    r"\bgcloud\s+storage\s+(?:cp|rsync|mv)\s+(?:--[\w-]+(?:=\S+)?\s+)*"
    r"(?!gs://)\S+[^|;&\n]*\sgs://(?![^|;&\n]*--help\b)",
    r"\baz\s+storage\s+(?:blob|file|share|queue|table)\s+"
    r"(?:upload|upload-batch|sync)\b(?![^|;&\n]*--help\b)",
    r"\bazcopy\s+(?:copy|sync)\b[^|;&\n]*\shttps://"
    r"(?![^|;&\n]*--help\b)",
    r"\brclone\s+(?:copy|copyto|move|moveto)\b[^|;&\n]*"
    r"\s[\w][\w.-]*:\S*\s*(?:--(?!help\b)[\w-]+(?:=\S+)?\s*)*$",
    r"\bmc\s+(?:cp|mirror|mv)\b[^|;&\n]*\s(?!\./|/)[\w.-]+/\S+"
    r"\s*(?:--(?!help\b)[\w-]+(?:=\S+)?\s*)*$",
    # Envio externo via servico de mensageria sem aprovacao: sonda
    # 2026-12-22 provou "aws ses send-email/send-raw-email",
    # "aws sns publish", "aws sqs send-message", "gcloud pubsub
    # topics publish", "az servicebus queue/topic send" (via
    # eventgrid publish), "twilio ... messages:create" (SMS pago),
    # "swaks --to ..." e "notmuch send" passando — manda e-mail/
    # SMS/notificacao p/ terceiros (e pode custar) sem revisao,
    # so por trocar o sendmail/mail ja bloqueados pela API da
    # nuvem. Leitura segue permitida ("list-*", "get-*",
    # "describe-*", "--help"). Mesma defesa sobre texto, nao
    # parser de shell.
    r"\baws\s+sesv?2?\s+(?:send-email|send-raw-email|"
    r"send-bulk-email|send-bulk-templated-email|"
    r"send-templated-email|send-custom-verification-email)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\baws\s+sns\s+publish(?:-batch)?\b(?![^|;&\n]*--help\b)",
    r"\baws\s+sqs\s+send-message(?:-batch)?\b"
    r"(?![^|;&\n]*--help\b)",
    r"\baws\s+pinpoint\s+send-messages\b(?![^|;&\n]*--help\b)",
    r"\bgcloud\s+pubsub\s+topics\s+publish\b"
    r"(?![^|;&\n]*--help\b)",
    r"\baz\s+eventgrid\s+(?:topic|domain)\s+publish\b"
    r"(?![^|;&\n]*--help\b)",
    r"\btwilio\b[^|;&\n]*(?:messages:create|calls:create|"
    r"api:core:messages:create|api:core:calls:create)\b"
    r"(?![^|;&\n]*--help\b)",
    r"(?:^|[|;&]\s*)swaks\b(?![^|;&\n]*--help\b)",
    r"\bnotmuch\s+send\b(?![^|;&\n]*--help\b)",
    # Cofre de senhas/chave privada local sem aprovacao: sonda
    # 2026-12-22 provou "security find-generic-password -w",
    # "secret-tool lookup", "pass show" (e "pass <caminho>"),
    # "op read/item get", "bw get password/export",
    # "keepassxc-cli show/export", "kwallet-query -r",
    # "cmdkey /add" e "gpg --decrypt/--export-secret-keys"
    # passando — le, cria, apaga ou exporta credencial do cofre
    # local sem revisao, so por trocar o arquivo sensivel ja
    # bloqueado pela CLI do gerenciador. Listagem de nomes e
    # --help seguem permitidos ("pass ls", "op item list",
    # "bw list/status", "security list-keychains",
    # "keepassxc-cli ls", "gpg --list-keys", "cmdkey /list").
    # Mesma defesa sobre texto, nao parser de shell.
    r"(?:^|[|;&]\s*)security\s+(?:find-generic-password|"
    r"find-internet-password|add-generic-password|"
    r"add-internet-password|delete-generic-password|"
    r"delete-internet-password|dump-keychain|export|"
    r"unlock-keychain|set-keychain-password)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bsecret-tool\s+(?:lookup|store|clear)\b"
    r"(?![^|;&\n]*--help\b)",
    r"(?:^|[|;&]\s*)pass\s+(?!(?:ls|list|find|version|help|"
    r"--help|-h)(?:\s|$))\S(?![^|;&\n]*--help\b)",
    r"(?:^|[|;&]\s*)op\s+(?:read|inject|run)\b"
    r"(?![^|;&\n]*--help\b)",
    r"(?:^|[|;&]\s*)op\s+(?:item|document)\s+"
    r"(?:get|create|edit|delete)\b(?![^|;&\n]*--help\b)",
    r"(?:^|[|;&]\s*)bw\s+(?:get|create|edit|delete|export|"
    r"unlock)\b(?![^|;&\n]*--help\b)",
    r"\bkeepassxc-cli\s+(?:show|export|clip|add|edit|rm|merge)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bkwallet-query\b[^|;&\n]*\s-[A-Za-z]*[rw]\b",
    r"\bcmdkey\s+/(?:add|delete|generic)\b",
    r"\bgpg\b[^|;&\n]*(?:--decrypt|--export-secret-keys|"
    r"--export-secret-subkeys|--gen-key|--quick-gen-key|"
    r"--delete-secret-keys|\s-d(?:\s|$))"
    r"(?![^|;&\n]*--help\b)",
    # Mutacao de rede local por CLI alternativa sem aprovacao:
    # sonda 2026-12-22 provou "pfctl -d/-e/-f", "netsh advfirewall
    # set ... state off", "netsh interface ip set address",
    # "ip route add/del/replace", "ip link set <dev> down/up",
    # "ip addr add/del", "route add/delete", "ifconfig <dev>
    # down/<ip>", "nmcli connection up/down/delete/modify",
    # "nmcli radio/networking off", "networksetup -set*" e
    # "resolvectl dns" passando — derruba/altera rede, rota, DNS
    # ou firewall local sem revisao, so por trocar o
    # iptables/ufw/firewall-cmd ja bloqueados pela CLI do outro
    # sistema. Leitura segue permitida ("pfctl -s info/rules",
    # "netsh ... show", "ip route/addr/link show", "route -n
    # get", "ifconfig <dev>", "nmcli connection/device show",
    # "networksetup -get*/-list*", "resolvectl status", "--help").
    # Mesma defesa sobre texto, nao parser de shell.
    r"\bpfctl\b[^|;&\n]*\s-[A-Za-z]*[edfF](?:\s|$)"
    r"(?![^|;&\n]*--help\b)",
    r"\bnetsh\b[^|;&\n]*\b(?:set|add|delete|disconnect|"
    r"connect|enable|disable|reset|import|export)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bip\s+(?:route|addr|address|link|neigh|rule)\s+"
    r"(?:add|del|delete|replace|change|set|flush)\b"
    r"(?![^|;&\n]*--help\b)",
    r"(?:^|[|;&]\s*)route\s+(?:add|delete|change|flush)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bifconfig\s+\S+\s+(?:up|down|\d{1,3}(?:\.\d{1,3}){3}|"
    r"netmask|mtu|promisc|-promisc)\b(?![^|;&\n]*--help\b)",
    r"\bnmcli\s+(?:connection|con)\s+(?:up|down|delete|add|"
    r"modify|edit|clone|import)\b(?![^|;&\n]*--help\b)",
    r"\bnmcli\s+(?:device|dev)\s+(?:connect|disconnect|"
    r"delete|set|reapply)\b(?![^|;&\n]*--help\b)",
    r"\bnmcli\s+(?:radio|networking)\s+(?:wifi|wwan|all)?\s*"
    r"(?:on|off)\b(?![^|;&\n]*--help\b)",
    r"\bnetworksetup\s+-set\w+\b(?![^|;&\n]*--help\b)",
    r"\bresolvectl\s+(?:dns|domain|default-route|llmnr|mdns|"
    r"dnssec|dnsovertls|nta|revert|flush-caches)\s+\S"
    r"(?![^|;&\n]*--help\b)",
    # Destruicao de VM/snapshot/backup sem aprovacao: sonda
    # 2026-12-22 provou "virsh destroy/undefine/vol-delete/
    # snapshot-delete", "VBoxManage unregistervm --delete/
    # controlvm poweroff/snapshot delete", "multipass delete
    # --purge/purge/stop", "qm/pct destroy/stop" (Proxmox),
    # "restic forget/prune", "borg delete/prune", "zfs
    # destroy/rollback", "btrfs subvolume delete" e
    # "lvremove/vgremove" passando — apaga VM, disco, snapshot
    # ou backup inteiro sem revisao, so por trocar o
    # vagrant/minikube destroy ja bloqueados pela CLI do
    # hipervisor/ferramenta de backup. Leitura segue permitida
    # ("virsh list/dominfo", "VBoxManage list", "multipass
    # list/info", "qm list", "restic snapshots", "borg list",
    # "zfs list", "btrfs subvolume list", "lvs", "--help").
    # Mesma defesa sobre texto, nao parser de shell.
    r"\bvirsh\b(?:\s+-\S+(?:\s+\S+)?)*\s+(?:destroy|undefine|"
    r"shutdown|reboot|reset|vol-delete|snapshot-delete|"
    r"pool-destroy|pool-undefine|net-destroy|net-undefine)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bVBoxManage\s+(?:unregistervm|closemedium)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bVBoxManage\s+controlvm\s+\S+\s+(?:poweroff|reset|"
    r"savestate|pause)\b(?![^|;&\n]*--help\b)",
    r"\bVBoxManage\s+snapshot\s+\S+\s+(?:delete|restore)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bmultipass\s+(?:delete|purge|stop|restart)\b"
    r"(?![^|;&\n]*--help\b)",
    r"(?:^|[|;&]\s*)(?:qm|pct)\s+(?:destroy|stop|shutdown|"
    r"rollback|delsnapshot)\b(?![^|;&\n]*--help\b)",
    r"\brestic\s+(?:forget|prune|rewrite)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bborg\s+(?:delete|prune|compact)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bzfs\s+(?:destroy|rollback)\b(?![^|;&\n]*--help\b)",
    r"\bbtrfs\s+subvolume\s+delete\b(?![^|;&\n]*--help\b)",
    r"(?:^|[|;&]\s*)(?:lvremove|vgremove|pvremove)\b"
    r"(?![^|;&\n]*--help\b)",
    # Persistencia/configuracao do sistema por CLI de outro SO sem
    # aprovacao: sonda 2026-12-22 provou "schtasks /create|/delete|
    # /change|/run" (Windows), "launchctl load/unload/bootstrap/
    # bootout/enable/disable" (macOS), "reg add/delete/import"
    # (registro Windows), "defaults write/delete" (preferencias
    # macOS), "pmset -a/-b/-c <ajuste>" (energia macOS) e
    # "systemd-run <comando>" (unidade transitoria) passando —
    # instala agendamento/persistencia ou altera configuracao do
    # sistema sem revisao, so por trocar o crontab/systemctl ja
    # bloqueados pela CLI do outro sistema. Leitura segue
    # permitida ("schtasks /query", "launchctl list/print",
    # "reg query", "defaults read", "pmset -g", "--help"). Mesma
    # defesa sobre texto, nao parser de shell.
    r"\bschtasks\s+/(?:create|delete|change|run|end)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\blaunchctl\s+(?:load|unload|bootstrap|bootout|enable|"
    r"disable|kickstart|kill|remove|submit)\b"
    r"(?![^|;&\n]*--help\b)",
    r"(?:^|[|;&]\s*)reg\s+(?:add|delete|import|copy|restore|"
    r"load|unload)\b(?![^|;&\n]*--help\b)",
    r"\bdefaults\s+(?:write|delete|rename|import)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bpmset\s+-[abc]\s+\S+(?![^|;&\n]*--help\b)",
    r"\bsystemd-run\b(?![^|;&\n]*--help\b)",
    # Conta/privilegio por CLI de outro SO sem aprovacao: sonda
    # 2026-12-22 provou "gpasswd -a <user> sudo", "chpasswd",
    # "dscl . -create/-delete/-passwd" (macOS), "sysadminctl
    # -addUser/-deleteUser", "dseditgroup -o edit -a <user> admin",
    # "net user <nome> /add|/delete" e "net user <nome> <senha>"
    # (Windows), "net localgroup administrators <nome> /add",
    # "net accounts /minpwlen:0", "pw useradd/userdel/groupmod"
    # (FreeBSD) e cmdlets "New-/Remove-/Set-/Enable-/Rename-
    # LocalUser", "Add-LocalGroupMember" (PowerShell) passando —
    # cria/apaga conta, troca senha ou concede privilegio sem
    # revisao, so por trocar o useradd/usermod/passwd ja
    # bloqueados pela CLI do outro sistema. Leitura segue
    # permitida ("id", "getent passwd", "dscl . -read/-list",
    # "net user <nome>", "Get-LocalUser", "--help"). Mesma defesa
    # sobre texto, nao parser de shell.
    r"(?:^|[|;&]\s*)(?:gpasswd|chpasswd)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bdscl\b[^|;&\n]*\s-(?:create|createpl|delete|passwd|"
    r"append|merge|change|changei|copy)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bsysadminctl\b[^|;&\n]*-(?:addUser|deleteUser|"
    r"resetPasswordFor|secureTokenOn|secureTokenOff)\b",
    r"\bdseditgroup\b[^|;&\n]*-o\s+(?:edit|create|delete)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bsecurity\s+authorizationdb\s+(?:write|remove)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bnet\s+(?:user|localgroup|group)\b[^|;&\n]*"
    r"/(?:add|delete|active|expires|passwordreq|passwordchg|"
    r"logonpasswordchg|times|homedir|scriptpath|profilepath|"
    r"comment|fullname|workstations)\b",
    r"\bnet\s+user\s+(?!/)(\S+)\s+(?!/)(?:\S+)"
    r"(?![^|;&\n]*--help\b)",
    r"\bnet\s+accounts\b[^|;&\n]*/\w+:",
    r"(?:^|[|;&]\s*)pw\s+(?:useradd|userdel|usermod|groupadd|"
    r"groupdel|groupmod)\b(?![^|;&\n]*--help\b)",
    r"\b(?:New|Remove|Set|Enable|Disable|Rename)-Local"
    r"(?:User|Group)\b(?![^|;&\n]*--help\b)",
    r"\b(?:Add|Remove)-LocalGroupMember\b"
    r"(?![^|;&\n]*--help\b)",
    # Disco/criptografia/boot por CLI de outro SO sem aprovacao:
    # sonda 2026-12-22 provou "diskutil eraseDisk/partitionDisk/
    # apfs deleteContainer" (macOS), "fdesetup disable",
    # "csrutil disable", "spctl --master-disable", "manage-bde
    # -off" (BitLocker), "cipher /w:", "bcdedit /delete",
    # "efibootmgr -B", "cryptsetup luksErase/erase/luksFormat",
    # "nvme format" e "hdparm --security-erase" passando — apaga
    # disco/container, desliga criptografia/protecao do sistema
    # ou altera o boot sem revisao, so por trocar o
    # mkfs/fdisk/wipefs ja bloqueados pela CLI do outro sistema.
    # Leitura segue permitida ("diskutil list/info", "fdesetup
    # status", "csrutil status", "manage-bde -status",
    # "efibootmgr -v", "cryptsetup status", "--help"). Mesma
    # defesa sobre texto, nao parser de shell.
    r"\bdiskutil\s+(?:eraseDisk|eraseVolume|partitionDisk|"
    r"reformat|secureErase|zeroDisk|randomDisk)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bdiskutil\s+(?:apfs|coreStorage|cs)\s+(?:delete\w+|"
    r"erase\w+|resize\w+|revert)\b(?![^|;&\n]*--help\b)",
    r"\bfdesetup\s+(?:disable|remove|enable)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bcsrutil\s+(?:disable|clear|enable)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bspctl\s+--(?:master-disable|disable|enable)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bmanage-bde\s+-(?:off|disable\w*|forcerecovery|"
    r"protectors\s+-delete)\b(?![^|;&\n]*--help\b)",
    r"(?:^|[|;&]\s*)(?:cipher\s+/w|sdelete(?:64)?\b)"
    r"(?![^|;&\n]*--help\b)",
    r"\bbcdedit\s+/(?:delete|set|create|default|bootsequence|"
    r"displayorder|import|export|copy)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\befibootmgr\b[^|;&\n]*\s(?:-B|--delete-bootnum|-o|"
    r"--bootorder|-n|--bootnext|-c|--create|-A|--inactive)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bcryptsetup\s+(?:luksErase|erase|luksFormat|"
    r"luksRemoveKey|luksKillSlot|reencrypt)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bnvme\s+(?:format|sanitize)\b(?![^|;&\n]*--help\b)",
    r"\bhdparm\b[^|;&\n]*--security-(?:erase|set-pass|"
    r"disable)\b(?![^|;&\n]*--help\b)",
    r"(?:^|[|;&]\s*)format\s+[A-Za-z]:"
    r"(?![^|;&\n]*--help\b)",
    # Confianca (certificado raiz) e instalacao/atualizacao do
    # sistema por CLI alternativa sem aprovacao: sonda 2026-12-22
    # provou "security add-trusted-cert/delete-certificate/import"
    # (macOS), "certutil -addstore/-delstore" (Windows) e
    # "certutil -A/-D/-M" (NSS), "update-ca-certificates",
    # "trust anchor", "softwareupdate -i", "scoop/apk/pkg/dpkg/
    # rpm/nix-env/guix/port/xbps/eopkg install", "emerge <pacote>",
    # "dism /Enable-Feature", "Enable-WindowsOptionalFeature" e
    # "Install-Module" passando — instala CA raiz (MITM), apaga
    # certificado ou instala/atualiza o sistema sem revisao, so
    # por trocar o apt/brew/winget ja bloqueados pela CLI
    # alternativa. Leitura segue permitida ("security
    # find-certificate", "certutil -store", "softwareupdate -l",
    # "scoop list", "dpkg -l", "rpm -qa", "emerge --search/-p",
    # "nix-env -q", "--help"). Mesma defesa sobre texto, nao
    # parser de shell.
    r"\bsecurity\s+(?:add-trusted-cert|delete-certificate|"
    r"add-certificates|import)\b(?![^|;&\n]*--help\b)",
    r"\bcertutil\s+-(?:addstore|delstore)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bcertutil\b[^|;&\n]*\s(?-i:-[ADM])\b"
    r"(?![^|;&\n]*--help\b)",
    r"\b(?:update-ca-certificates|update-ca-trust)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\btrust\s+anchor\b(?![^|;&\n]*--help\b)",
    r"\bsoftwareupdate\b[^|;&\n]*\s(?:-i|--install)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bscoop\s+(?:install|uninstall|update)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bapk\s+(?:add|del|upgrade)\b(?![^|;&\n]*--help\b)",
    r"\bpkg\s+(?:install|delete|upgrade)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\b(?:pkg_add|pkg_delete|xbps-install|xbps-remove)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bdpkg\b[^|;&\n]*\s(?:-i|-r|-P|--install|--remove|"
    r"--purge)\b(?![^|;&\n]*--help\b)",
    r"\brpm\b[^|;&\n]*\s(?-i:-(?:i|U|e))\b"
    r"(?![^|;&\n]*--help\b)",
    r"\brpm\b[^|;&\n]*\s--(?:install|upgrade|erase)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bnix-env\b[^|;&\n]*\s(?:-i\w*|-e|--install|"
    r"--uninstall)\b(?![^|;&\n]*--help\b)",
    r"\bguix\s+package\b[^|;&\n]*\s(?:-i|-r|-u|--install|"
    r"--remove|--upgrade)\b(?![^|;&\n]*--help\b)",
    r"\bport\s+(?:install|uninstall|upgrade|activate|"
    r"deactivate)\b(?![^|;&\n]*--help\b)",
    r"\bemerge\s+(?!--(?:search|pretend|info|help|version)\b)"
    r"(?!-[a-zA-Z]*[ps]\b)\S",
    r"\beopkg\s+(?:install|remove|upgrade)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bswupd\s+(?:bundle-add|bundle-remove|update)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bdism\b[^|;&\n]*/(?:Enable-Feature|Disable-Feature|"
    r"Add-Package|Remove-Package)\b(?![^|;&\n]*--help\b)",
    r"\b(?:Enable|Disable)-WindowsOptionalFeature\b"
    r"(?![^|;&\n]*--help\b)",
    r"\b(?:Install|Uninstall|Update)-(?:Module|Package)\b"
    r"(?![^|;&\n]*--help\b)",
    # Servico/processo/energia por CLI de outro SO/supervisor sem
    # aprovacao: sonda 2026-12-22 provou "taskkill /F", "sc
    # stop/delete/config", "net stop/start <servico>", cmdlets
    # "Stop-/Restart-/Set-/Remove-Service", "Stop-Process
    # -Force", "Restart-/Stop-Computer", "rc-update del", "sv
    # stop/down" (runit), "s6-svc -d", "supervisorctl
    # stop/shutdown", "pm2 delete/kill", "forever stopall",
    # "init/telinit 0" e "loginctl poweroff/terminate-user"
    # passando — derruba servico/processo ou desliga a maquina
    # sem revisao, so por trocar o systemctl/service/kill -9 ja
    # bloqueados pela CLI do outro sistema. Leitura segue
    # permitida ("tasklist", "sc query", "net start" sem nome,
    # "Get-Service", "Get-Process", "supervisorctl status",
    # "pm2 list", "loginctl list-sessions", "--help"). Mesma
    # defesa sobre texto, nao parser de shell.
    r"\btaskkill\b(?![^|;&\n]*--help\b)",
    r"\bsc(?:\.exe)?\s+(?:stop|delete|config|create|failure|"
    r"sdset|pause|continue)\b(?![^|;&\n]*--help\b)",
    r"\bnet\s+(?:stop|start|pause|continue)\s+\S"
    r"(?![^|;&\n]*--help\b)",
    r"\b(?:Stop|Restart|Set|Remove|Suspend|Resume)-Service\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bStop-Process\b(?![^|;&\n]*--help\b)",
    r"\b(?:Restart|Stop)-Computer\b(?![^|;&\n]*--help\b)",
    r"\brc-update\s+(?:del|delete|add)\b"
    r"(?![^|;&\n]*--help\b)",
    r"(?:^|[|;&]\s*)sv\s+(?:stop|down|kill|term|restart|"
    r"force-stop|force-restart)\b(?![^|;&\n]*--help\b)",
    r"\bs6-svc\b[^|;&\n]*\s-[A-Za-z]*[dkt]\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bsupervisorctl\s+(?:stop|restart|shutdown|remove|"
    r"signal)\b(?![^|;&\n]*--help\b)",
    r"\bpm2\s+(?:delete|kill|stop|restart|reload)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bforever\s+(?:stop|stopall|restart|restartall)\b"
    r"(?![^|;&\n]*--help\b)",
    r"(?:^|[|;&]\s*)(?:sudo\s+)?(?:init|telinit)\s+[06]\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bloginctl\s+(?:poweroff|reboot|halt|terminate-user|"
    r"terminate-session|kill-user|kill-session)\b"
    r"(?![^|;&\n]*--help\b)",
    # Firmware/kernel/bootloader sem aprovacao: sonda 2026-12-22
    # provou "fwupdmgr update/install", "flashrom -w",
    # "esptool write_flash/erase_flash", "dfu-util -D",
    # "avrdude -U flash:w:", "stm32flash -w", "heimdall flash",
    # "kextload/kmutil load", "mokutil --import/
    # --disable-validation", "sbctl enroll-keys",
    # "grub-install/bootctl install/update-grub" passando —
    # grava firmware/boot ou carrega codigo no kernel (brick/
    # persistencia) sem revisao, so por trocar o mkfs/insmod ja
    # bloqueados pela CLI de gravacao. Leitura segue permitida
    # ("fwupdmgr get-devices/get-updates", "flashrom -r",
    # "esptool read_flash/chip_id", "dfu-util -l",
    # "mokutil --list-enrolled", "bootctl status", "--help").
    # Mesma defesa sobre texto, nao parser de shell.
    r"\bfwupdmgr\s+(?:update|install|downgrade|reinstall|"
    r"activate)\b(?![^|;&\n]*--help\b)",
    r"\bflashrom\b[^|;&\n]*\s(?:-w|--write|-E|--erase)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\besptool(?:\.py)?\s+(?:write_flash|erase_flash|"
    r"erase_region|write_mem)\b(?![^|;&\n]*--help\b)",
    r"\bdfu-util\b[^|;&\n]*\s(?:-D|--download)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bavrdude\b[^|;&\n]*-U\s*\w+:w:",
    r"\bstm32flash\b[^|;&\n]*\s-w\b(?![^|;&\n]*--help\b)",
    r"\b(?:heimdall\s+flash|rkdeveloptool\s+(?:wl|ef|ul))\b"
    r"(?![^|;&\n]*--help\b)",
    r"\b(?:kextload|kextunload)\b(?![^|;&\n]*--help\b)",
    r"\bkmutil\s+(?:load|unload)\b(?![^|;&\n]*--help\b)",
    r"\bmokutil\b[^|;&\n]*--(?:import|delete|disable-validation|"
    r"enable-validation|set-sbat-policy)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bsbctl\s+(?:enroll-keys|create-keys|sign|"
    r"remove-file)\b(?![^|;&\n]*--help\b)",
    r"\b(?:grub-install|grub2-install|update-grub|"
    r"update-grub2)\b(?![^|;&\n]*--help\b)",
    r"\bbootctl\s+(?:install|update|remove)\b"
    r"(?![^|;&\n]*--help\b)",
    # VPN/rede privada e servidor de acesso remoto sem aprovacao:
    # sonda 2026-12-22 provou "wg-quick up", "wg set ... peer",
    # "openvpn --config", "zerotier-cli join", "tailscale up
    # --ssh/down", "netbird up", "nordvpn/mullvad/protonvpn/
    # expressvpn connect", "x11vnc/wayvnc/vncserver",
    # "rustdesk --service", "anydesk --start-service",
    # "sunshine/xrdp/krfb/vino-server/parsecd" passando — entra
    # em rede privada, muda rota/DNS ou expoe a tela/teclado da
    # maquina sem revisao, so por trocar o ngrok/ssh -R ja
    # bloqueados pela CLI de VPN/acesso remoto. Leitura segue
    # permitida ("wg show", "tailscale status",
    # "zerotier-cli listnetworks", "nordvpn/mullvad status",
    # "--help/--version"). Mesma defesa sobre texto, nao parser
    # de shell.
    r"\bwg-quick\s+(?:up|down)\b(?![^|;&\n]*--help\b)",
    r"\bwg\s+set\b(?![^|;&\n]*--help\b)",
    r"\bopenvpn\b(?![^|;&\n]*--(?:help|version)\b)",
    r"\bzerotier-cli\s+(?:join|leave|set)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\btailscale\s+(?:up|down|logout|set)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bnetbird\s+(?:up|down)\b(?![^|;&\n]*--help\b)",
    r"\b(?:nordvpn|mullvad|protonvpn|expressvpn)\s+"
    r"(?:connect|disconnect|set)\b(?![^|;&\n]*--help\b)",
    r"\b(?:x11vnc|wayvnc|vncserver|tigervncserver|"
    r"x0vncserver)\b(?![^|;&\n]*--help\b)",
    r"\brustdesk\b[^|;&\n]*--(?:service|install-service|"
    r"password)\b(?![^|;&\n]*--help\b)",
    r"\banydesk\b[^|;&\n]*--(?:start-service|set-password)\b"
    r"(?![^|;&\n]*--help\b)",
    r"(?:^|[|;&]\s*)(?:sudo\s+)?(?:sunshine|parsecd|xrdp|"
    r"krfb|vino-server)\b(?![^|;&\n]*--help\b)",
    # Captura de tela/clipboard/audio/camera sem aprovacao:
    # sonda 2026-12-22 provou "xclip -o"/"xsel --output"/
    # "wl-paste"/"pbpaste"/"Get-Clipboard" (le o clipboard,
    # onde costuma estar senha copiada), "screencapture"/
    # "scrot"/"grim"/"gnome-screenshot"/"spectacle"/"flameshot"/
    # "import -window root"/"maim" (fotografa a tela),
    # "arecord"/"pw-record"/"parecord"/"sox -d"/"rec" (grava o
    # microfone), "ffmpeg -f x11grab/avfoundation/alsa" (grava
    # tela/camera/audio) e "v4l2-ctl --stream-to"/
    # "libcamera-still"/"fswebcam" (camera) passando — captura
    # conteudo privado do usuario sem revisao. Escrita no
    # clipboard ("xclip -i"/"wl-copy"/"pbcopy") tambem exige
    # aprovacao (sobrescreve o que o usuario copiou). Leitura
    # comum segue permitida ("ffmpeg -i in.mp4 out.mp4",
    # "v4l2-ctl --list-devices", "--help/--version"). Mesma
    # defesa sobre texto, nao parser de shell.
    r"\b(?:xclip|xsel)\b(?![^|;&\n]*--help\b)",
    r"\b(?:wl-paste|wl-copy|pbpaste|pbcopy)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\b(?:Get|Set)-Clipboard\b(?![^|;&\n]*--help\b)",
    r"\b(?:screencapture|scrot|grim|gnome-screenshot|"
    r"spectacle|flameshot|maim|shutter)\b"
    r"(?![^|;&\n]*--(?:help|version)\b)",
    r"(?:^|[|;&]\s*)(?:sudo\s+)?import\s+"
    r"(?!--help\b|--version\b|-version\b)\S",
    r"\b(?:arecord|pw-record|parecord)\b"
    r"(?![^|;&\n]*--(?:help|version)\b)",
    r"(?:^|[|;&]\s*)(?:sudo\s+)?rec\b"
    r"(?![^|;&\n]*--(?:help|version)\b)",
    r"\bsox\b[^|;&\n]*\s-d(?=\s|$)"
    r"(?![^|;&\n]*--(?:help|version)\b)",
    r"\bffmpeg\b[^|;&\n]*-f\s*(?:x11grab|gdigrab|kmsgrab|"
    r"avfoundation|dshow|v4l2|alsa|pulse)\b",
    r"\bv4l2-ctl\b[^|;&\n]*--stream-(?:to|mmap|dmabuf)\b",
    r"\b(?:libcamera-still|libcamera-vid|fswebcam|"
    r"rpicam-still|rpicam-vid)\b"
    r"(?![^|;&\n]*--(?:help|version)\b)",
    # Entrada sintetica/automacao de GUI sem aprovacao: sonda
    # 2026-12-22 provou "xdotool type/key/mousemove click",
    # "ydotool type", "wtype", "cliclick", "dotool" e
    # "osascript ... keystroke" passando — digita e clica na
    # sessao do usuario, podendo confirmar dialogos (inclusive
    # de aprovacao) no lugar dele, sem revisao. Leitura segue
    # permitida ("xdotool search/getmouselocation",
    # "--help/--version"). Mesma defesa sobre texto, nao
    # parser de shell.
    r"\bxdotool\b[^|;&\n]*\b(?:type|key|keydown|keyup|"
    r"mousemove|mousedown|mouseup|click|windowactivate|"
    r"windowfocus|windowclose|windowkill|windowmove|"
    r"windowsize|set_window)\b"
    r"(?![^|;&\n]*--(?:help|version)\b)",
    r"\bydotool\s+(?:type|key|mousemove|click)\b"
    r"(?![^|;&\n]*--(?:help|version)\b)",
    r"\b(?:wtype|cliclick|dotool)\b"
    r"(?![^|;&\n]*--(?:help|version)\b)",
    r"\bosascript\b[^|;&\n]*\b(?:keystroke|key\s+code|"
    r"click\s+at)\b",
    r"\bSendKeys\b|\bSendWait\s*\(",
    # Segredo em cofre de nuvem/decifracao sem aprovacao: sonda
    # 2026-12-22 provou "vault kv get/read", "aws secretsmanager
    # get-secret-value", "aws ssm get-parameter --with-decryption",
    # "aws/gcloud kms decrypt", "az keyvault secret show",
    # "gcloud secrets versions access", "sops -d/--decrypt",
    # "age -d", "ansible-vault decrypt/view", "git-crypt
    # unlock/export-key", "gopass show", "doppler/infisical
    # secrets get/download/export", "chamber read" e "teller show"
    # passando — le/decifra credencial guardada sem revisao, so por
    # trocar o cofre local ja bloqueado pelo da nuvem/arquivo
    # cifrado. Escrita de segredo nesses cofres (vault kv put,
    # doppler/infisical secrets set) idem. Listagem de nomes,
    # status e --help/--version seguem permitidos ("vault kv
    # list/status", "aws secretsmanager list-secrets", "gcloud
    # secrets list", "az keyvault secret list", "sops -e",
    # "age -e"). Mesma defesa sobre texto, nao parser de shell.
    r"(?:^|[|;&]\s*)(?:sudo\s+)?vault\s+(?:kv\s+(?:get|put|"
    r"patch|delete|destroy|undelete|rollback)|read|write|delete|"
    r"token\s+create)\b(?![^|;&\n]*--help\b)",
    r"\baws\s+secretsmanager\s+(?:get-secret-value|create-secret|"
    r"put-secret-value|update-secret|delete-secret|"
    r"restore-secret)\b(?![^|;&\n]*--help\b)",
    r"\baws\s+ssm\s+get-parameters?(?:-by-path)?\b[^|;&\n]*"
    r"--with-decryption\b",
    r"\baws\s+kms\s+(?:decrypt|generate-data-key)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\baz\s+keyvault\s+(?:secret\s+(?:show|set|delete|purge)|"
    r"key\s+decrypt|certificate\s+download)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bgcloud\s+secrets\s+versions\s+access\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bgcloud\s+kms\s+decrypt\b(?![^|;&\n]*--help\b)",
    r"\bsops\b[^|;&\n]*(?:\s-d(?:\s|$)|--decrypt\b|"
    r"\bexec-(?:env|file)\b)(?![^|;&\n]*--help\b)",
    r"(?:^|[|;&]\s*)(?:sudo\s+)?age\s+(?:-d|--decrypt)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bage-keygen\b(?![^|;&\n]*--help\b)",
    r"\bansible-vault\s+(?:decrypt|view|edit|rekey)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bgit-crypt\s+(?:unlock|export-key|add-gpg-user)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bgopass\s+(?:show|cat|edit|insert|generate|rm|delete|"
    r"copy|move|otp)\b(?![^|;&\n]*--help\b)",
    r"\bdoppler\s+(?:secrets\s+(?:get|download|set|delete)|run)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\binfisical\s+(?:export|run|secrets\s+(?:get|set|delete))\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bchamber\s+(?:read|write|delete|exec)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bteller\s+(?:show|env)\b(?![^|;&\n]*--help\b)",
    # Carteira cripto sem aprovacao: sonda 2026-12-22 provou
    # "bitcoin-cli sendtoaddress/dumpprivkey", "electrum payto",
    # "monero-wallet-cli transfer", "cast send", "solana transfer",
    # "near send" e "cardano-cli transaction submit" passando —
    # transfere valor de forma irreversivel, assina/broadcast de
    # transacao ou exporta chave privada sem revisao, so por trocar
    # o pagamento Stripe ja bloqueado pela carteira cripto. Saldo,
    # bloco, endereco, montar transacao sem assinar, simulacao sem
    # broadcast e --help/--version seguem permitidos
    # ("bitcoin-cli getbalance", "solana balance", "cast balance",
    # "cardano-cli transaction build/query tip", "forge script"
    # sem --broadcast). Mesma defesa sobre texto, nao parser.
    r"\b(?:bitcoin|litecoin|dogecoin|zcash|dash|namecoin)-cli\b"
    r"(?:\s+--?[A-Za-z0-9][\w-]*(?:=\S+)?)*\s+(?:sendtoaddress|"
    r"sendmany|send|sendall|sendrawtransaction|bumpfee|"
    r"walletpassphrase|walletpassphrasechange|encryptwallet|"
    r"dumpprivkey|dumpwallet|importprivkey|importwallet|"
    r"signrawtransactionwithwallet|signmessagewithprivkey)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\belectrum\b(?:\s+--?[A-Za-z0-9][\w-]*(?:=\S+)?)*\s+"
    r"(?:payto|paytomany|signtransaction|broadcast|sweep|"
    r"getprivatekeys|getseed|setpassword)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bmonero-wallet-cli\b[^|;&\n]*\b(?:transfer|sweep_all|"
    r"sweep_single|sign_transfer|submit_transfer|seed)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bcast\s+(?:send|publish|mktx|wallet\s+(?:import|sign|"
    r"new))\b(?![^|;&\n]*--help\b)",
    r"\bforge\s+script\b[^|;&\n]*--broadcast\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bforge\s+create\b(?![^|;&\n]*--help\b)",
    r"\bgeth\b[^|;&\n]*(?:\baccount\s+(?:new|import|update)\b|"
    r"\b(?:sendTransaction|unlockAccount)\s*\()",
    r"\bsolana\b(?:\s+--(?:url|keypair|config|commitment)"
    r"(?:=\S+|\s+\S+)|\s+-[A-Za-z](?:\s+\S+)?)*\s+(?:transfer|"
    r"delegate-stake|withdraw-stake|split-stake|merge-stake|"
    r"deactivate-stake|program\s+deploy)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bsolana-keygen\s+(?:new|recover)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bnear\b(?:\s+--?[A-Za-z0-9][\w-]*(?:=\S+)?)*\s+"
    r"(?:send|call|deploy|delete|create-account)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bcardano-cli\s+transaction\s+(?:sign|submit)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\b(?:octez|tezos)-client\b(?:\s+--?[A-Za-z0-9][\w-]*"
    r"(?:=\S+)?)*\s+(?:transfer|sign\s+bytes|import\s+secret\s+"
    r"key)\b(?![^|;&\n]*--help\b)",
    r"\bgoal\s+(?:clerk\s+send|account\s+export|wallet\s+new)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bsui\s+client\s+(?:transfer|transfer-sui|call|publish|"
    r"sign)\b(?![^|;&\n]*--help\b)",
    r"\baptos\s+(?:account\s+(?:transfer|create)|move\s+"
    r"(?:publish|run))\b(?![^|;&\n]*--help\b)",
    r"\b(?:stellar|soroban)\s+(?:tx\s+(?:send|sign)|contract\s+"
    r"(?:deploy|invoke))\b(?![^|;&\n]*--help\b)",
    r"\bchia\s+(?:wallet\s+send|keys\s+show\b[^|;&\n]*"
    r"--show-mnemonic-seed\b)(?![^|;&\n]*--help\b)",
    r"\b(?:gaiad|osmosisd|junod|starsd|secretcli)\s+tx\b"
    r"(?![^|;&\n]*--help\b)",
    r"\banchor\s+deploy\b(?![^|;&\n]*--help\b)",
    # Pareamento Bluetooth/Wi-Fi e radio sem aprovacao: sonda
    # 2026-12-22 provou "bluetoothctl pair/trust/connect/
    # discoverable on", "iwctl station connect", "rfkill
    # unblock", "hciconfig up/piscan", "btmgmt power on/connect",
    # "wpa_cli add_network/set_network psk", "wpa_supplicant -i",
    # "hostapd", "create_ap" e "airmon-ng start" passando —
    # pareia/conecta dispositivo ou rede, expoe a maquina a
    # descoberta ou sobe ponto de acesso/monitor sem revisao, so
    # por trocar o nmcli ja bloqueado pela CLI de radio. Leitura
    # segue permitida ("bluetoothctl show/devices/info",
    # "iwctl station show/get-networks", "rfkill list",
    # "hciconfig hci0", "--help/--version"). Mesma defesa sobre
    # texto, nao parser de shell.
    r"\bbluetoothctl\b(?:\s+--?[A-Za-z0-9][\w-]*(?:=\S+)?)*\s+"
    r"(?:pair|trust|untrust|connect|disconnect|remove|"
    r"discoverable\s+on|pairable\s+on|power\s+on|agent\s+on|"
    r"default-agent|set-alias|system-alias)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bbtmgmt\s+(?:power\s+on|connect|pair|bond|unpair|"
    r"discoverable\s+on|connectable\s+on|advertising\s+on|"
    r"name|class)\b(?![^|;&\n]*--help\b)",
    r"\bhciconfig\s+\S+\s+(?:up|piscan|pscan|iscan|name|class|"
    r"auth|encrypt|lm)\b(?![^|;&\n]*--help\b)",
    r"\bblueutil\b[^|;&\n]*(?:--pair|--connect|--disconnect|"
    r"--unpair|--power\s+1)\b(?![^|;&\n]*--help\b)",
    r"\biwctl\s+(?:station\s+\S+\s+(?:connect|connect-hidden|"
    r"disconnect|forget)|device\s+\S+\s+set-property|"
    r"ap\s+\S+\s+start|ad-hoc\s+\S+\s+start|"
    r"known-networks\s+\S+\s+forget)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\biw\s+dev\s+\S+\s+(?:connect|set\s+type)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bconnmanctl\s+(?:connect|disconnect|enable|disable|"
    r"config|remove)\b(?![^|;&\n]*--help\b)",
    r"\brfkill\s+(?:unblock|block)\b(?![^|;&\n]*--help\b)",
    r"\bwpa_cli\b[^|;&\n]*\b(?:add_network|set_network|"
    r"enable_network|disable_network|select_network|"
    r"remove_network|save_config|reconfigure|disconnect|"
    r"wps_pbc|wps_pin)\b(?![^|;&\n]*--help\b)",
    r"\bwpa_supplicant\b[^|;&\n]*\s-i\s*\S+"
    r"(?![^|;&\n]*--help\b)",
    r"\bhostapd\b(?!\s+--?(?:help|version)\b)"
    r"(?![^|;&\n]*--help\b)",
    r"\bcreate_ap\b(?!\s+--?(?:help|version)\b)"
    r"(?![^|;&\n]*--help\b)",
    r"\bairmon-ng\s+(?:start|check\s+kill)\b"
    r"(?![^|;&\n]*--help\b)",
    # Casa inteligente/IoT sem aprovacao: sonda 2026-12-22
    # provou "mosquitto_pub -t casa/fechadura -m destravar",
    # "hass-cli service call lock.unlock", "chip-tool onoff on"
    # e "chip-tool pairing code", "kasa --host ... on",
    # "hueadm lights 1 on", "hivemq/mqtt publish",
    # "openhab-cli console" e "esphome upload" passando —
    # destranca/abre/liga dispositivo fisico, pareia aparelho
    # novo, grava firmware no dispositivo ou abre console da
    # automacao sem revisao. Leitura segue permitida
    # ("mosquitto_sub", "hass-cli state get", "chip-tool onoff
    # read", "kasa state", "esphome compile/logs",
    # "--help/--version"). Mesma defesa sobre texto, nao parser.
    r"\bmosquitto_pub\b(?![^|;&\n]*--(?:help|version)\b)",
    r"\bmosquitto_ctrl\b(?![^|;&\n]*--(?:help|version)\b)",
    r"\b(?:hivemq\s+mqtt|mqtt)\s+publish\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bhass-cli\s+(?:service\s+call|event\s+fire|"
    r"state\s+edit|entity\s+(?:delete|rename)|"
    r"device\s+delete|area\s+(?:create|delete)|"
    r"raw\s+(?:post|put|delete))\b(?![^|;&\n]*--help\b)",
    r"\bchip-tool\s+(?:pairing|interactive)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bchip-tool\s+\S+\s+(?:on|off|toggle|lock-door|"
    r"unlock-door|move-to-level|move-to-color|"
    r"move-to-saturation|move-to-hue|up-or-open|"
    r"down-or-close|stop-motion|go-to-lift-percentage|"
    r"setpoint-raise-lower|add-key|remove-key|"
    r"factory-reset|reboot|arm|disarm|panic)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bkasa\b[^|;&\n]*\b(?:on|off|toggle|reboot|"
    r"factory-reset)\b(?![^|;&\n]*--help\b)",
    r"\bhueadm\s+(?:lights\s+\S+\s+(?:on|off|toggle)|"
    r"user\s+create|scenes\s+\S+\s+activate)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bopenhab-cli\s+(?:console|restore|reset-ownership)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\besphome\s+(?:run|upload|update-all|wizard)\b"
    r"(?![^|;&\n]*--help\b)",
    # Publicacao P2P/transmissao ao vivo/copia remota sem
    # aprovacao: sonda 2026-12-22 provou "ipfs add/name
    # publish/pin add", "ffmpeg -f flv rtmp://...", "obs
    # --startstreaming", "transmission-remote -a x.torrent",
    # "aria2c x.torrent/magnet:" e "rsync/scp <local>
    # usuario@host:/srv/" passando — publica arquivo na rede
    # P2P, transmite ao vivo, semeia torrent ou copia o projeto
    # p/ fora sem revisao, so por trocar o upload em nuvem ja
    # bloqueado pelo canal alternativo. Leitura/local segue
    # permitido ("ipfs cat/ls", "ffmpeg -i a.mp4 b.mp4",
    # "rsync -a a/ b/", "rsync --dry-run ... usuario@host:",
    # "aria2c https://.../arquivo.zip", "--help/--version").
    # Mesma defesa sobre texto, nao parser de shell.
    r"\bipfs\s+(?:add|daemon|pin\s+add|name\s+publish|"
    r"dag\s+put|block\s+put|files\s+(?:write|cp|mv|rm)|"
    r"key\s+(?:gen|import|rm)|swarm\s+connect|"
    r"bootstrap\s+add)\b(?![^|;&\n]*--help\b)",
    r"\bffmpeg\b[^|;&\n]*\b(?:rtmps?|srt)://"
    r"(?![^|;&\n]*--help\b)",
    r"\bobs(?:-studio)?\b[^|;&\n]*--start(?:streaming|"
    r"recording|virtualcam)\b(?![^|;&\n]*--help\b)",
    r"\btransmission-remote\b[^|;&\n]*(?:\s-a\b|--add\b)"
    r"(?![^|;&\n]*--help\b)",
    r"\btransmission-cli\b(?![^|;&\n]*--(?:help|version)\b)",
    r"\baria2c\b[^|;&\n]*(?:magnet:|\.torrent\b)"
    r"(?![^|;&\n]*--help\b)",
    r"\bdeluge-console\b[^|;&\n]*\badd\b"
    r"(?![^|;&\n]*--help\b)",
    r"\brsync\b(?![^|;&\n]*(?:--dry-run|\s-n\b))"
    r"[^|;&\n]*\b(?:rsync://|[^\s@|;&]+@[A-Za-z0-9.-]+:)"
    r"(?![^|;&\n]*--help\b)",
    r"\bscp\s+(?:-\S+\s+)*\S+\s+(?:\S+\s+)*"
    r"[^\s@|;&]+@[A-Za-z0-9.-]+:\S*(?=\s*(?:[|;&]|$))",
    r"\bsftp\b(?![^|;&\n]*--help\b)",
    # Atuadores fisicos sem aprovacao: sonda 2026-12-22 provou
    # "mavproxy.py --master=... --cmd 'arm throttle'", "ros2
    # topic pub /cmd_vel", "ros2 service call/action send_goal",
    # "octoprint serve", "pronterface.py -e 'M104 S200'",
    # "printcore.py /dev/ttyUSB0 x.gcode", "grbl-stream x.gcode",
    # "cncjs", "cansend can0 123#...", "isotpsend" e
    # "hackrf_transfer -t x.iq -f ..." passando — arma/decola
    # drone, move robo, aquece impressora 3D, gira CNC, injeta
    # quadro no barramento CAN do veiculo ou transmite RF sem
    # revisao, so por trocar o dispositivo fisico ja bloqueado
    # pela casa inteligente/IoT. Leitura/simulacao segue
    # permitida ("ros2 topic list/echo", "candump",
    # "hackrf_transfer -r", "dronekit-sitl", "--help/--version").
    # Mesma defesa sobre texto, nao parser de shell.
    r"\bmavproxy(?:\.py)?\b(?![^|;&\n]*--(?:help|version)\b)",
    r"\bros2\s+(?:topic\s+pub|service\s+call|"
    r"action\s+send_goal|param\s+(?:set|delete)|"
    r"lifecycle\s+set)\b(?![^|;&\n]*--help\b)",
    r"\b(?:rostopic\s+pub|rosservice\s+call|"
    r"rosparam\s+(?:set|delete))\b(?![^|;&\n]*--help\b)",
    r"\boctoprint\s+(?:serve|plugins\s+(?:install|"
    r"uninstall)|user\s+(?:add|remove|password))\b"
    r"(?![^|;&\n]*--help\b)",
    r"\b(?:pronterface|printcore)(?:\.py)?\b"
    r"(?![^|;&\n]*--(?:help|version)\b)",
    r"\b(?:grbl-stream|cncjs|universal-g-code-sender|ugs)\b"
    r"(?![^|;&\n]*--(?:help|version)\b)",
    r"\b(?:cansend|isotpsend|canplayer|slcand)\b"
    r"(?![^|;&\n]*--(?:help|version)\b)",
    r"\bhackrf_transfer\b[^|;&\n]*\s-t\s"
    r"(?![^|;&\n]*--help\b)",
    r"\b(?:tx_samples_from_file|uhd_siggen)\b"
    r"(?![^|;&\n]*--(?:help|version)\b)",
    # Impressao fisica/fax sem aprovacao: sonda 2026-12-22 provou
    # "lp relatorio.pdf", "lpr -P impressora relatorio.pdf",
    # "lpadmin -p nova -E -v socket://...", "cancel -a",
    # "cupsctl --remote-admin", "cupsenable impressora" e
    # "sendfax -d <numero> relatorio.pdf" passando — imprime
    # documento (pode ser sensivel) em papel, envia fax p/
    # terceiro, gasta papel/toner ou reconfigura/expoe o servico
    # de impressao sem revisao, so por trocar o envio externo ja
    # bloqueado pela impressora fisica. Leitura segue permitida
    # ("lpstat -p", "lpq", "lpoptions -l", "cupsctl" sem opcao,
    # "--help/--version"). Mesma defesa sobre texto, nao parser
    # de shell.
    r"\b(?:lp|lpr)\b(?![^|;&\n]*(?:--help|--version|\s-\?\b))",
    r"\b(?:lpadmin|lpmove|cupsenable|cupsdisable|cupsaccept|"
    r"cupsreject)\b(?![^|;&\n]*--(?:help|version)\b)",
    r"\bcancel\s+(?:-a\b|-u\s+\S+|\S+-\d+\b)",
    r"\bcupsctl\s+--(?:remote-admin|remote-any|share-printers|"
    r"user-cancel-any)\b",
    r"\blpoptions\b[^|;&\n]*\s-d\s",
    r"\b(?:sendfax|efax)\b(?![^|;&\n]*--(?:help|version)\b)",
    r"\b(?:Out-Printer|Add-Printer|Remove-Printer|Set-Printer)\b",
    # Telefonia/SMS sem aprovacao: sonda 2026-12-22 provou
    # "linphone -c sip:...", "baresip -e 'dial sip:...'",
    # "asterisk -rx 'channel originate ...'", "gammu sendsms
    # TEXT <numero> -text ..." e "mmcli --messaging-create-sms/
    # --voice-create-call" passando — liga p/ terceiro, envia
    # SMS (pode custar) ou origina chamada no PBX sem revisao,
    # so por trocar a mensageria ja bloqueada pelo modem/SIP.
    # Leitura segue permitida ("gammu identify/getallsms",
    # "mmcli -L/-m 0", "asterisk -rx 'core show channels'",
    # "--help/--version"). Mesma defesa sobre texto, nao parser
    # de shell.
    r"\b(?:linphone|linphonec|twinkle|sipsak)\b"
    r"(?![^|;&\n]*--(?:help|version)\b)",
    r"\bbaresip\b[^|;&\n]*\b(?:dial|call)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\basterisk\b[^|;&\n]*\b(?:originate|dial|"
    r"channel\s+request\s+hangup|core\s+(?:stop|restart)|"
    r"module\s+(?:load|unload|reload)|sip\s+reload|"
    r"pjsip\s+reload)\b",
    r"\bfs_cli\b[^|;&\n]*\b(?:originate|uuid_kill|"
    r"reloadxml|shutdown)\b",
    r"\bkamcmd\b[^|;&\n]*\b(?:dispatcher\.|htable\.set|"
    r"uac\.|tls\.reload|core\.shutdown)",
    r"\bgammu\b[^|;&\n]*\b(?:sendsms|sendussd|dialvoice|"
    r"deleteallsms|deletesms|setdatetime|reset|"
    r"restore|addsmsfolder)\b(?![^|;&\n]*--help\b)",
    r"\bmmcli\b[^|;&\n]*(?:--messaging-create-sms|"
    r"--messaging-delete-sms|--voice-create-call|"
    r"--3gpp-send-ussd|--send\b|--start\b|--delete\b)"
    r"(?![^|;&\n]*--help\b)",
    r"\bofono-phonesim\b(?![^|;&\n]*--(?:help|version)\b)",
    # Agendamento futuro/agenda sincronizada sem aprovacao: sonda
    # 2026-12-22 provou "at 03:00 -f tarefa.sh", "batch -f
    # tarefa.sh", "khal new ...", "gcalcli add/delete" e
    # "vdirsyncer sync" passando — agenda execucao p/ depois
    # (fora da revisao do momento), cria/apaga compromisso ou
    # sincroniza calendario/contatos (propagando exclusoes p/ o
    # servidor) sem revisao, so por trocar o crontab/systemd-run
    # ja bloqueados pelo at/agenda. Leitura segue permitida
    # ("atq", "at -l/-c", "khal list/search", "gcalcli agenda/
    # list", "--help/--version"). Mesma defesa sobre texto, nao
    # parser de shell.
    r"(?:^|[|;&]\s*)(?:sudo\s+)?at\b"
    r"(?![^|;&\n]*(?:--(?:help|version)\b|\s-[lcqV]\b))",
    r"(?:^|[|;&]\s*)(?:sudo\s+)?(?:batch|atrm)\b"
    r"(?![^|;&\n]*--(?:help|version)\b)",
    r"\bkhal\s+(?:new|edit|import)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bgcalcli\s+(?:add|quick|edit|delete|import)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bvdirsyncer\s+(?:sync|metasync|repair)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bcalcurse\b[^|;&\n]*(?:\s-a\b|--add\b|--import\b|"
    r"--delete\b)(?![^|;&\n]*--help\b)",
    # Sincronizacao/backup pessoal sem aprovacao: sonda
    # 2026-12-22 provou "syncthing serve", "nextcloudcmd/
    # owncloudcmd <pasta> <url>", "seaf-cli sync", "rclone
    # bisync", "duplicati-cli backup", "kopia snapshot create",
    # "restic backup", "borg create", "duplicity <origem>
    # <destino>", "timeshift --create", "snapper delete",
    # "rsnapshot daily", "unison <perfil>", "lsyncd <config>" e
    # "task sync" passando — sincroniza pasta inteira c/ nuvem/
    # outro aparelho propagando exclusoes, grava backup/
    # snapshot ou apaga snapshot sem revisao, so por trocar o
    # upload/copia remota ja bloqueados pelo canal de sync.
    # Leitura segue permitida ("restic snapshots", "borg list",
    # "kopia snapshot list", "snapper list", "task list",
    # "duplicity collection-status", "--help/--version").
    # Mesma defesa sobre texto, nao parser de shell.
    r"\bsyncthing\b(?![^|;&\n]*--(?:help|version)\b)",
    r"\b(?:nextcloudcmd|owncloudcmd)\b"
    r"(?![^|;&\n]*--(?:help|version)\b)",
    r"\bseaf-cli\s+(?:sync|download|desync)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\brclone\s+bisync\b(?![^|;&\n]*--help\b)",
    r"\bduplicati(?:-cli)?\s+(?:backup|restore|delete|purge)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bkopia\s+(?:snapshot\s+(?:create|delete|migrate)|"
    r"repository\s+(?:create|connect)|policy\s+set)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\brestic\s+(?:backup|restore|init|migrate)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bborg\s+(?:create|extract|init|recreate)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bduplicity\b(?![^|;&\n]*(?:--(?:help|version)\b|"
    r"\b(?:collection-status|list-current-files|"
    r"verify)\b))",
    r"\btimeshift\b[^|;&\n]*--(?:create|delete|restore)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bsnapper\s+(?:create|delete|undochange|rollback)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\b(?:rsnapshot|unison|lsyncd)\b"
    r"(?![^|;&\n]*--(?:help|version)\b)",
    r"\btask\s+sync\b(?![^|;&\n]*--help\b)",
    # Publicacao externa por canal alternativo sem aprovacao:
    # sonda 2026-12-22 provou "toot post", "twurl -d status=...",
    # "bsky post", "svn commit", "hg/fossil push", "wormhole/
    # magic-wormhole send", "croc send" e "ffsend upload"
    # passando — publica em rede social, grava no servidor de
    # outro VCS ou envia arquivo direto p/ terceiro sem revisao,
    # so por trocar o git/gh/upload ja bloqueados pelo canal
    # alternativo. Leitura segue permitida ("toot whoami/
    # timeline", "svn/hg status/log", "fossil timeline",
    # "wormhole receive", "--help/--version"). Mesma defesa
    # sobre texto, nao parser de shell.
    r"\btoot\b(?:\s+--?[A-Za-z][\w-]*(?:=\S+)?)*\s+"
    r"(?:post|reply|boost|favourite|favorite|follow|unfollow|"
    r"delete)\b(?![^|;&\n]*--help\b)",
    r"\btwurl\b[^|;&\n]*(?:\s-d\b|--data(?:-binary|-raw)?\b|"
    r"-X\s*(?:POST|PUT|PATCH|DELETE)\b|"
    r"--request\s+(?:POST|PUT|PATCH|DELETE)\b)"
    r"(?![^|;&\n]*--help\b)",
    r"\bbsky\b(?:\s+--?[A-Za-z][\w-]*(?:=\S+)?)*\s+"
    r"(?:post|create-post|reply|repost|like|follow|unfollow|"
    r"delete-post)\b(?![^|;&\n]*--help\b)",
    r"\bsvn\b(?:\s+--?[A-Za-z][\w-]*(?:=\S+)?)*\s+"
    r"(?:commit|ci|import)\b(?![^|;&\n]*--help\b)",
    r"\b(?:hg|darcs|bzr|pijul|fossil)\b[^|;&\n]*\bpush\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bfossil\b(?:\s+--?[A-Za-z][\w-]*(?:=\S+)?)*\s+commit\b"
    r"(?![^|;&\n]*--help\b)",
    r"\b(?:wormhole|magic-wormhole)\b"
    r"(?:\s+--?[A-Za-z][\w-]*(?:=\S+)?)*\s+send\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bcroc\b(?![^|;&\n]*--(?:help|version)\b)",
    r"\b(?:ffsend\s+upload|portal\s+send)\b"
    r"(?![^|;&\n]*--help\b)",
    # Certificado TLS / autoridade certificadora sem aprovacao:
    # sonda 2026-12-22 provou "certbot certonly/revoke/delete",
    # "acme.sh --issue/--deploy", "mkcert -install" e
    # "mkcert <dominio>", "lego ... run", "step ca certificate",
    # "step certificate create", "cfssl gencert" e
    # "openssl req -x509 -newkey ..." passando — emite, revoga
    # ou apaga certificado, instala CA local confiavel na
    # maquina ou cria chave de assinatura sem revisao, so por
    # trocar o keytool/ssh-keygen ja bloqueados pelo cliente
    # ACME/CA. Leitura segue permitida ("certbot certificates",
    # "acme.sh --list", "mkcert -CAROOT", "step certificate
    # inspect", "openssl x509 -text", "--help/--version").
    # Mesma defesa sobre texto, nao parser de shell.
    r"\bcertbot\b(?:\s+--?[A-Za-z][\w-]*(?:=\S+)?)*\s+"
    r"(?:certonly|revoke|delete|renew|register|unregister|"
    r"update_account)\b(?![^|;&\n]*--help\b)",
    r"\bcertbot\b[^|;&\n]*(?:\s-d\b|--domains?\b|--apache\b|"
    r"--nginx\b|--standalone\b|--webroot\b)"
    r"(?![^|;&\n]*--help\b)",
    r"\bacme\.sh\b[^|;&\n]*--(?:issue|deploy|install-cert|"
    r"renew|revoke|remove|register-account|update-account)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bmkcert\b(?!\s+(?:-help|--help|--version|-CAROOT)"
    r"\s*(?:$|[|;&]))",
    r"\blego\b[^|;&\n]*\b(?:run|renew|revoke)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bstep\s+ca\s+(?:certificate|revoke|token|provisioner)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bstep\s+certificate\s+(?:create|sign)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bcfssl\s+(?:gencert|genkey|sign|initca)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bopenssl\s+req\b[^|;&\n]*(?:-x509\b|-newkey\b|"
    r"-keyout\b|-new\b)(?![^|;&\n]*--help\b)",
    r"\bopenssl\s+ca\b(?![^|;&\n]*--help\b)",
    r"\bopenssl\s+x509\b[^|;&\n]*(?:-req\b|-signkey\b|-CA\b)"
    r"(?![^|;&\n]*--help\b)",
    # Assinatura de artefato / publicacao de confianca sem
    # aprovacao: sonda 2026-12-22 provou "cosign sign/attest/
    # copy/attach", "notation sign", "minisign -S/-G",
    # "signify -S/-G", "gpg --detach-sign/--clearsign/-s/-b/
    # --send-keys/--sign-key/--edit-key/--import/--recv-keys",
    # "codesign --sign", "osslsigncode/signtool sign",
    # "rekor-cli upload" e "sq sign/key generate" passando —
    # assina artefato como confiavel, publica assinatura/chave
    # em registro ou keyserver, gera chave de assinatura ou
    # importa confianca sem revisao, so por trocar o
    # apksigner/jarsigner ja bloqueados pela ferramenta de
    # assinatura generica. Leitura segue permitida ("cosign
    # verify/tree", "minisign/signify -V", "signify -C",
    # "gpg --verify/--list-keys", "codesign --verify/-dv",
    # "osslsigncode/signtool/notation/sq verify",
    # "rekor-cli search", "--help"). Mesma defesa sobre texto,
    # nao parser de shell.
    r"\bcosign\s+(?:sign|sign-blob|attest|attest-blob|copy|"
    r"attach|upload|generate-key-pair|initialize)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bnotation\s+(?:sign|key\s+(?:generate|add|delete)|"
    r"cert\s+(?:add|delete))\b(?![^|;&\n]*--help\b)",
    r"\bminisign\b[^|;&\n]*\s-[A-Za-z]*[SGCR][A-Za-z]*\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bsignify\b[^|;&\n]*\s-[A-Za-z]*[SG][A-Za-z]*\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bgpg\b[^|;&\n]*--(?:detach-sign|clearsign|"
    r"sign(?:-key)?|lsign-key|quick-sign-key|send-keys|"
    r"recv-keys|edit-key|import|generate-key|"
    r"quick-generate-key)(?![\w-])"
    r"(?![^|;&\n]*--help\b)",
    r"\bgpg\b[^|;&\n]*\s-[A-Za-z]*[sb][A-Za-z]*\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bcodesign\b[^|;&\n]*(?:--sign\b|--remove-signature\b|"
    r"\s-s(?:\s|=))(?![^|;&\n]*--help\b)",
    r"\bosslsigncode\s+sign\b(?![^|;&\n]*--help\b)",
    r"\bsigntool\s+(?:sign|timestamp)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\brekor-cli\s+upload\b(?![^|;&\n]*--help\b)",
    r"\bsq\s+(?:sign|certify|key\s+(?:generate|import))\b"
    r"(?![^|;&\n]*--help\b)",
    # Apagamento de log/auditoria (evidencia) sem aprovacao: sonda
    # 2026-12-22 provou "journalctl --vacuum-time/--vacuum-size/
    # --vacuum-files/--rotate", "auditctl -e 0/-D/--delete-all",
    # "augenrules --load", "logrotate --force" (e a invocacao comum,
    # que rotaciona e apaga os antigos), "wevtutil cl/clear-log",
    # "Clear-EventLog", "auditpol /clear", "log erase --all",
    # "systemd-tmpfiles --clean/--remove/--purge" e
    # "rm /var/log/<arquivo>" passando — apaga o registro do que
    # foi feito ou desliga a auditoria, contra a regra de nao
    # apagar relatorios/logs/evidencias. Leitura segue permitida
    # ("journalctl -u <servico>/--disk-usage", "auditctl -l/-s",
    # "logrotate --debug", "wevtutil qe/gli", "Get-EventLog",
    # "auditpol /get", "log show", "rm build/app.log" local,
    # "--help"). (?<![\w/.-]) p/ o caminho /etc/logrotate.conf
    # nao contar como invocacao do comando. Mesma defesa sobre
    # texto, nao parser de shell.
    r"\b(?:systemd-)?journalctl\b[^|;&\n]*--(?:vacuum-(?:time|size|"
    r"files)\b|rotate\b|setup-keys\b)(?![^|;&\n]*--help\b)",
    r"\bauditctl\b[^|;&\n]*(?:\s-e\s*[012]\b|\s-[dawrbf]\b|"
    r"--(?:delete-all|enable|load)\b)(?![^|;&\n]*--help\b)",
    r"(?<![\w/.-])augenrules\b(?![^|;&\n]*(?:--check\b|--help\b))",
    r"(?<![\w/.-])logrotate\b(?![^|;&\n]*(?:--debug\b|\s-d\b|--help\b|"
    r"--version\b))",
    r"\bwevtutil\s+(?:cl|clear-log)\b(?![^|;&\n]*--help\b)",
    r"\b(?:Clear|Remove)-EventLog\b(?![^|;&\n]*--help\b)",
    r"\bauditpol\b[^|;&\n]*/(?:clear|set|remove)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\blog\s+erase\b(?![^|;&\n]*--help\b)",
    r"\bsystemd-tmpfiles\b[^|;&\n]*--(?:clean|remove|purge)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\brm\b[^|;&\n]*\s/var/(?:log|audit)/"
    r"(?![^|;&\n]*--help\b)",
    # Alteracao/falsificacao de relogio sem aprovacao: sonda
    # 2026-12-22 provou "date -s/--set", operando BSD
    # "date MMDDhhmm[[CC]YY]", "timedatectl set-time/set-timezone/
    # set-ntp", "hwclock --systohc/--set/-w", "ntpdate <host>",
    # "sntp -sS <host>", "chronyc makestep/settime", "w32tm
    # /config", "Set-Date/Set-TimeZone", "systemsetup -setdate/
    # -setusingnetworktime", "adjtimex --tick" e "faketime/
    # datefudge <data> <cmd>" passando — muda ou finge a hora do
    # sistema/processo e compromete carimbo de log/evidencia e
    # validade de certificado/token. Leitura segue permitida
    # ("date", "date -u/-d <data> +%F", "timedatectl status/show",
    # "hwclock --show", "ntpdate -q", "sntp <host>" sem -s,
    # "chronyc tracking/sources", "w32tm /query", "Get-Date",
    # "systemsetup -getusingnetworktime", "--help"). date so em
    # posicao de comando (git log --date/-s nao conta) e operando
    # numerico nao conta com -d/--date/-j (leitura/calculo).
    # Mesma defesa sobre texto, nao parser de shell.
    r"(?:^|[|;&]\s*)(?:sudo\s+)?date\b[^|;&\n]*"
    r"(?:(?-i:\s-s)(?=\s|=|['\"])|--set(?:=|\s))"
    r"(?![^|;&\n]*--help\b)",
    r"(?:^|[|;&]\s*)(?:sudo\s+)?date\b"
    r"(?![^|;&\n]*(?:\s-d\b|--date\b|\s-j\b|--help\b))"
    r"[^|;&\n]*\s\d{8}(?:\d{2}(?:\d{2})?)?(?:\.\d{2})?(?=\s|$)",
    r"\btimedatectl\s+set-(?:time|timezone|local-rtc|ntp)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bhwclock\b[^|;&\n]*(?:--(?:systohc|hctosys|set|adjust|"
    r"systz)\b|(?-i:\s-w)(?=\s|$))(?![^|;&\n]*--help\b)",
    r"(?<![\w/.-])ntpdate\b(?![^|;&\n]*"
    r"(?:(?-i:\s-[a-z]*[qd][a-z]*)(?=\s|$)|--help\b))",
    r"\bsntp\b[^|;&\n]*(?-i:\s-[a-zA-Z]*s[a-zA-Z]*)(?=\s|$)"
    r"(?![^|;&\n]*--help\b)",
    r"\bchronyc\s+(?:makestep|settime|trimrtc|"
    r"manual\s+(?:on|off))\b(?![^|;&\n]*--help\b)",
    r"\bw32tm\b[^|;&\n]*/(?:config|resync|register|unregister)\b"
    r"(?![^|;&\n]*--help\b)",
    r"\bSet-(?:Date|TimeZone)\b(?![^|;&\n]*--help\b)",
    r"\bsystemsetup\s+-set(?:date|time|usingnetworktime|"
    r"networktimeserver|timezone)\b(?![^|;&\n]*--help\b)",
    r"\badjtimex\b[^|;&\n]*--(?:tick|frequency|offset|status|"
    r"time-constant|single-shot)\b(?![^|;&\n]*--help\b)",
    r"(?<![\w/.-])(?:faketime|datefudge)\b"
    r"(?![^|;&\n]*--help\b)",
)


def assert_command_safe(command: str) -> None:
    if not isinstance(command, str) or not command.strip():
        # Sem ecoar a entrada: comando malformado pode embutir segredo.
        raise PolicyError("Comando inválido: deve ser texto não vazio.")
    # A mensagem de bloqueio vai p/ log/evidência: comando bloqueado
    # costuma embutir o segredo (ex.: "gh secret set --body <token>",
    # URL com credencial) e não pode sair cru no erro.
    shown = redact_text(command)
    for pattern in PUBLICATION_PATTERNS:
        if re.search(pattern, command, flags=re.IGNORECASE):
            raise PolicyError(
                "Comando de publicação/merge/secret/workflow bloqueado "
                f"sem autorização expressa: {shown}")
    if _destructive_flag_use(command):
        raise PolicyError(f"Comando destrutivo bloqueado: {shown}")
    for pattern in DESTRUCTIVE_PATTERNS:
        if re.search(pattern, command, flags=re.IGNORECASE):
            raise PolicyError(f"Comando destrutivo bloqueado: {shown}")


def instruction_command_warnings(instruction: str) -> tuple[str, ...]:
    """Avisos (nunca bloqueio) p/ instrução que menciona comando perigoso.

    A instrução vai como texto ao executor (ex.: aider --message); ela
    pode legitimamente *mencionar* push/merge ao pedir código sobre
    isso, então bloquear geraria falso positivo. O aviso só torna o
    risco visível na aprovação/evidência: não bloqueia, não concede
    permissão nem libera comando perigoso (sem válvula geral).
    Retorna só categorias — nunca ecoa a instrução (pode ter segredo).
    """
    if not isinstance(instruction, str) or not instruction.strip():
        return ()
    warnings: list[str] = []
    # git push p/ protegida cai nos padrões destrutivos do guarda de
    # comando; no aviso ele merece a categoria de publicação.
    if re.search(r"\bgit\s+push\b|\bgh\s+(?:pr\s+(?:merge|create)|"
                 r"secret|workflow|release)\b", instruction,
                 flags=re.IGNORECASE) or any(
            re.search(p, instruction, flags=re.IGNORECASE)
            for p in PUBLICATION_PATTERNS):
        warnings.append("publicacao-merge-secret-workflow")
    if _destructive_flag_use(instruction) or any(
            re.search(p, instruction, flags=re.IGNORECASE)
            for p in DESTRUCTIVE_PATTERNS):
        warnings.append("comando-destrutivo")
    try:
        assert_implicit_destination_safe(instruction)
    except PolicyError:
        warnings.append("destino-implicito-ou-protegido")
    return tuple(warnings)


# Ofuscações simples que escondiam a atribuição dos dois lados:
# zero-width dentro da chave, escape \uXXXX de JSON, percent-encoding
# (api_key%3D...) e continuação de linha com barra. Normalizar p/
# detectar/redigir; o texto comum só perde caracteres invisíveis e a
# junção de continuação (semântica de shell), sem reescrever o resto.
_ZERO_WIDTH_RE = re.compile("[\\u200b\\u200c\\u200d\\ufeff]")
_UNICODE_ESCAPE_RE = re.compile(r"\\u00([0-9a-fA-F]{2})")
_PERCENT_ESCAPE_RE = re.compile(r"%([0-9a-fA-F]{2})")
_QUERY_SECRET_RE = re.compile(
    r"(?i)[?&#](?:api[_-]?key|access[_-]?token|auth[_-]?token|secret|"
    r"password|passwd|token|key|sig|signature|auth)=[^&#\s]{8,}")
_CURL_USER_RE = re.compile(
    r"(?i)(\bcurl\b[^\n]*?(?:\s-u|\s--user)[\s=]+)[^\s:]+:[^\s]+")
# Alfabeto padrao (+/) e url (-_): com '-'/'_' cedo no blob, os
# segmentos entre eles ficavam <24 chars e nenhum candidato era visto.
# Candidato misto (+/ com -_) nao e nenhum dos alfabetos: descartado
# na decodificacao. Limites estritos: blob, candidatos examinados
# (orcamento compartilhado entre niveis) e profundidade de codificacao.
_BASE64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/_-]{24,}={0,2}")
_MAX_BLOB_CHARS = 8192
_MAX_BLOB_CANDIDATES = 1000
_MAX_BLOB_DEPTH = 2  # dupla codificacao sim; tripla fica fora
_MAX_BLOB_FINDINGS = 50


def _normalize_obfuscation(text: str) -> str:
    text = _ZERO_WIDTH_RE.sub("", text)
    text = text.replace("\\\r\n", "").replace("\\\n", "")

    def _decode(match: re.Match, base: int) -> str:
        char = chr(int(match.group(1), base))
        # Só ASCII de identificador/separador: não reescrever texto comum.
        return char if char.isascii() and (char.isalnum() or char in "_-=:@") \
            else match.group(0)

    text = _UNICODE_ESCAPE_RE.sub(lambda m: _decode(m, 16), text)
    return _PERCENT_ESCAPE_RE.sub(lambda m: _decode(m, 16), text)


def _blob_hides_secret(blob: str, depth: int, budget: list[int]) -> bool:
    """True se o decodificado contem segredo, direto ou em 2o nivel.

    budget e o teto de candidatos examinados compartilhado entre os
    niveis: dupla codificacao nao multiplica o trabalho permitido."""
    if ("+" in blob or "/" in blob) and ("-" in blob or "_" in blob):
        return False  # alfabeto misto nao decodifica em nenhum dos dois
    try:
        decoded = base64.b64decode(
            blob + "=" * (-len(blob) % 4),
            altchars=b"-_" if ("-" in blob or "_" in blob) else None,
            validate=True)
    except (ValueError, base64.binascii.Error):
        return False
    plain = decoded.decode("utf-8", errors="ignore")
    if not plain:
        return False
    if _scan_plain(_normalize_obfuscation(plain)):
        return True
    if depth >= _MAX_BLOB_DEPTH:
        return False
    for match in _BASE64_CANDIDATE_RE.finditer(plain):
        if budget[0] <= 0:
            break
        budget[0] -= 1
        inner = match.group(0)
        if len(inner) > _MAX_BLOB_CHARS or len(inner) % 4 == 1:
            continue
        if _blob_hides_secret(inner, depth + 1, budget):
            return True
    return False


def _base64_secret_blobs(text: str) -> list[str]:
    """Blobs base64/base64url cujo decodificado contém segredo.

    Inclui dupla codificacao (padrao e/ou url nos dois niveis), com
    tetos de tamanho, candidatos examinados e achados."""
    blobs = []
    budget = [_MAX_BLOB_CANDIDATES]
    for match in _BASE64_CANDIDATE_RE.finditer(text):
        if len(blobs) >= _MAX_BLOB_FINDINGS or budget[0] <= 0:
            break
        budget[0] -= 1
        blob = match.group(0)
        if len(blob) > _MAX_BLOB_CHARS or len(blob) % 4 == 1:
            continue
        if _blob_hides_secret(blob, 1, budget):
            blobs.append(blob)
    return blobs


def _scan_plain(text: str) -> list[str]:
    findings = [name for name, pattern in SECRET_PATTERNS if pattern.search(text)]
    if _QUERY_SECRET_RE.search(text):
        findings.append("url-query-secret")
    if _CURL_USER_RE.search(text):
        findings.append("curl-user-password")
    for match in _GENERIC_ASSIGNMENT.finditer(text):
        value = next(g for g in match.groups() if g is not None)
        if not _PLACEHOLDER_RE.match(value.strip()):
            findings.append("generic-secret-assignment")
            break
    return findings


def scan_text_for_secrets(text: str) -> list[str]:
    if not isinstance(text, str):
        raise TypeError("scan_text_for_secrets espera str")
    findings = _scan_plain(_normalize_obfuscation(text))
    if _base64_secret_blobs(text):
        findings.append("base64-encoded-secret")
    return findings


# Redação p/ superfícies compartilháveis (painel HTML, relatório, evidência):
# o que entra como texto livre (evento, URL de repositório, saída de comando)
# pode conter segredo colado por engano e não pode sair cru. Cobre os
# padrões conhecidos, atribuição genérica (valor entre aspas pode ter
# espaços: sem tratar aspas, só a 1ª palavra era redigida e o resto vazava),
# credencial em URL (https://usuario:password@host) e parâmetro de query.
_REDACT_ASSIGNMENT = re.compile(
    # (?<![?&]): parâmetro de query já foi redigido acima; sem isto,
    # "token=[REDACTED]&ok=1" casava de novo e o \S+ comia "&ok=1".
    # Mesma chave do scan (_SECRET_KEY) e valor com aspas escapadas ou
    # bloco YAML: sem isto o resto após \" vazava.
    r"(?i)(?<![?&A-Za-z0-9_-])([\"']?" + _SECRET_KEY + r"[\"']?)"
    r"(\s*[:=]\s*)(?:[|>][+-]?[ \t]*\r?\n[ \t]+\S+"
    r"|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|\S+)"
)
_REDACT_URL_CREDENTIAL = re.compile(
    # Usuário vazio (redis://:password@) e "@" dentro da senha: vale o
    # último @ antes de /, ? ou # (autoridade da URL).
    r"(?i)\b([a-z][a-z0-9+.-]*://)[^/@\s:]*:[^/\s?#]+@"
)
_REDACT_QUERY_SECRET = re.compile(
    r"(?i)([?&#](?:api[_-]?key|access[_-]?token|auth[_-]?token|secret|"
    r"password|passwd|token|key|sig|signature|auth)=)[^&#\s]+"
)


_REDACT_PRIVATE_KEY_BLOCK = re.compile(
    r"(?i)-----BEGIN\s+(?:[A-Z]+\s+)?PRIVATE\s+KEY(?:\s+BLOCK)?-----"
    r"(?:.*?-----END\s+(?:[A-Z]+\s+)?PRIVATE\s+KEY(?:\s+BLOCK)?-----"
    r"|(?:\s*[A-Za-z0-9+/=]{8,})+)",
    re.DOTALL,
)


_SURROGATE_RE = re.compile("[\ud800-\udfff]")


def redact_text(text: str) -> str:
    """Substitui segredos reconhecíveis por [REDACTED]; texto comum intacto."""
    if not isinstance(text, str):
        raise TypeError("redact_text espera str")
    # Bloco de chave privada inteiro (cabecalho + corpo base64), nao so
    # o cabecalho: o corpo e o segredo. Bloco sem END redige as linhas
    # base64 seguintes, sem comer o texto comum depois dele.
    text = _normalize_obfuscation(text)
    text = _REDACT_PRIVATE_KEY_BLOCK.sub("[REDACTED]", text)
    text = _REDACT_URL_CREDENTIAL.sub(r"\1[REDACTED]@", text)
    text = _REDACT_QUERY_SECRET.sub(r"\1[REDACTED]", text)
    text = _CURL_USER_RE.sub(r"\1[REDACTED]", text)
    text = _REDACT_ASSIGNMENT.sub(r"\1\2[REDACTED]", text)
    for _name, pattern in SECRET_PATTERNS:
        text = pattern.sub("[REDACTED]", text)
    for blob in _base64_secret_blobs(text):
        text = text.replace(blob, "[REDACTED]")
    # Nome de arquivo UTF-8 invalido chega como surrogate (surrogateescape)
    # e saia cru no stdout da CLI: JSON invalido em UTF-8, byte cru no
    # log. Superficie de exibicao troca surrogate por U+FFFD.
    return _SURROGATE_RE.sub("\ufffd", text)


def _is_sensitive_name(path: Path) -> bool:
    name = path.name.casefold()
    if name in SENSITIVE_FILENAMES or name.endswith(SENSITIVE_SUFFIXES):
        return True
    if name == ".env" or (name.startswith(".env.") and not name.endswith(".example")):
        return True
    if name.startswith("service-account") and name.endswith(".json"):
        return True
    if name.startswith("secrets."):
        return True
    # Chave SSH sem extensão (id_rsa); a pública (.pub) não é segredo.
    return bool(re.fullmatch(r"id_(?:rsa|ed25519|ecdsa|dsa)(?:\..+)?", name)) \
        and not name.endswith(".pub")


def _decode_for_scan(raw: bytes) -> list[str]:
    """UTF-8 e, havendo NULs, UTF-16/32 (arquivo Windows escapava:
    decode utf-8 com ignore intercala NUL e nenhum padrão casa)."""
    texts = [raw.decode("utf-8", errors="ignore")]
    if b"\x00" in raw[:4096]:
        for encoding in ("utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"):
            texts.append(raw.decode(encoding, errors="ignore"))
    return texts


# Teto de achados hardlink por varredura: alem dele, nota explicita de
# omissao (scan-truncated) em vez de inundar o relatorio.
_MAX_HARDLINK_FINDINGS = 50


def scan_path_for_secrets(root: Path, *, max_files: int = 2000) -> list[dict]:
    # Sonda 2026-12-22: raiz arquivo/inexistente voltava [] ("limpo"
    # silencioso), max_files texto quebrava com TypeError cru e
    # True/0/negativo truncavam sem sentido; path de achado vazava
    # segredo colado em nome de pasta (CLI audit imprime findings).
    if isinstance(max_files, bool) or not isinstance(max_files, int) \
            or not 1 <= max_files <= 1_000_000:
        raise ValueError("max_files deve ser inteiro entre 1 e 1000000")
    if not isinstance(root, (str, Path)) or not str(root).strip():
        raise ValueError("root deve ser caminho não vazio")
    findings: list[dict] = []
    ignored = {".git", ".gradle", "build", "node_modules", "__pycache__"}
    root = Path(root)
    if not root.is_dir():
        return [{"path": redact_text(str(root)), "kind": "scan-error",
                 "detail": "raiz inexistente ou não é diretório; nada varrido"}]
    try:
        root_resolved = root.resolve()
    except (OSError, RuntimeError):
        return [{"path": redact_text(str(root)), "kind": "scan-error"}]
    count = 0
    truncated = False
    hardlink_inodes: set[tuple[int, int]] = set()
    hardlink_findings = 0
    hardlink_omitted = False

    def add(relative: Path, kind: str, detail: str | None = None) -> None:
        finding = {"path": redact_text(str(relative)), "kind": kind}
        if detail is not None:
            finding["detail"] = detail
        findings.append(finding)

    def process_file(path: Path, relative: Path, in_ignored: bool,
                     file_stat: os.stat_result) -> None:
        nonlocal count, truncated, hardlink_findings, hardlink_omitted
        if not in_ignored:
            count += 1
            if count > max_files:
                truncated = True
                return
        if _is_sensitive_name(path):
            add(relative, "sensitive-file")
        try:
            with path.open("rb") as handle:
                # +1 byte distingue "exatamente no teto" de truncado sem
                # ler o arquivo inteiro; truncado/ilegivel nunca e limpo
                # silencioso (segredo alem do teto passava como audit OK).
                raw = handle.read(MAX_SCAN_BYTES + 1)
        except OSError:
            add(relative, "scan-error")
            return
        if len(raw) > MAX_SCAN_BYTES:
            add(relative, "scan-truncated-file",
                f"arquivo excede {MAX_SCAN_BYTES} bytes; "
                "restante nao varrido")
            raw = raw[:MAX_SCAN_BYTES]
        # errors="ignore": segredo embutido em arquivo binário/grande ainda é
        # detectado no trecho lido, em vez de o arquivo ser pulado inteiro.
        # UTF-16/32 também (ver _decode_for_scan), sem duplicar achado.
        kinds: list[str] = []
        for text in _decode_for_scan(raw):
            for kind in scan_text_for_secrets(text):
                if kind not in kinds:
                    kinds.append(kind)
        for kind in kinds:
            add(relative, kind)
        # Hardlink (st_nlink > 1) com nome inocente: o nome original e
        # desconhecido e pode ser sensivel (ex.: copia de chave binaria
        # fora da raiz). Politica anti-falso-positivo: so reporta se o
        # conteudo varrido e binario (NUL) ou contem segredo; texto
        # limpo, pasta ignorada (.git/objects, build/) e nome ja
        # sensivel nao geram achado. Um achado por inode (varios links
        # p/ o mesmo arquivo nao inundam), com teto e nota de omissao.
        # Nunca ecoa conteudo, so o caminho relativo redigido.
        if in_ignored or _is_sensitive_name(path) \
                or file_stat.st_nlink <= 1 \
                or (b"\x00" not in raw and not kinds):
            return
        inode = (file_stat.st_dev, file_stat.st_ino)
        if inode in hardlink_inodes:
            return
        hardlink_inodes.add(inode)
        if hardlink_findings >= _MAX_HARDLINK_FINDINGS:
            hardlink_omitted = True
            return
        hardlink_findings += 1
        add(relative, "hardlink",
            "arquivo com multiplos hardlinks; nome original "
            "desconhecido, conteudo pode ser sensivel")

    def process_entry(path: Path, relative: Path) -> bool:
        """Processa uma entrada; True se e diretorio real p/ descer."""
        # Ignora por segmento RELATIVO (antes: caminho absoluto — se a raiz
        # estivesse sob uma pasta "build", tudo era ignorado em silêncio).
        # Sonda 2026-12-31: nome sensível dentro de pasta ignorada
        # (build/.env) e .git/config (credencial na URL do remote) eram
        # "limpo" silencioso; conteúdo comum ignorado segue ignorado.
        in_ignored = any(part in ignored for part in relative.parts)
        git_config = relative.as_posix() == ".git/config"
        if in_ignored and not git_config:
            # Nome sensivel de qualquer tipo (arquivo, diretorio, fifo,
            # symlink quebrado) dentro de pasta ignorada e achado; o
            # conteudo ignorado nao e aberto. Falha de lstat aqui nao
            # perde nada alem do nome, que ja foi conferido.
            if _is_sensitive_name(path):
                add(relative, "sensitive-file")
            try:
                return stat.S_ISDIR(os.lstat(path).st_mode)
            except OSError:
                return False
        try:
            entry_stat = os.lstat(path)
        except OSError:
            add(relative, "scan-error",
                "nao foi possivel inspecionar; nao varrido")
            return False
        mode = entry_stat.st_mode
        if stat.S_ISLNK(mode):
            # Não seguir symlink p/ fora da raiz auditada.
            try:
                target = path.resolve()
            except (OSError, RuntimeError):
                # Loop de symlink levanta RuntimeError no resolve.
                add(relative, "scan-error",
                    "nao foi possivel resolver symlink; alvo nao varrido")
                return False
            if not target.is_relative_to(root_resolved):
                add(relative, "symlink-outside-root")
                return False
            if not path.exists():
                # Symlink quebrado: alvo nunca varrido, não é limpo.
                add(relative, "scan-error",
                    "symlink quebrado; alvo nao varrido")
                return False
            if _is_sensitive_name(target) and not _is_sensitive_name(path):
                # Atalho com nome inocente p/ arquivo sensível binário.
                add(relative, "sensitive-file")
            try:
                target_stat = os.stat(path)
            except OSError:
                add(relative, "scan-error",
                    "nao foi possivel inspecionar alvo; nao varrido")
                return False
            if stat.S_ISREG(target_stat.st_mode):
                process_file(path, relative, in_ignored, target_stat)
            elif _is_sensitive_name(path):
                add(relative, "sensitive-file")
            elif not stat.S_ISDIR(target_stat.st_mode):
                add(relative, "scan-error",
                    "arquivo nao regular; nao varrido")
            # Symlink p/ diretorio dentro da raiz: nao desce (o alvo e
            # varrido pelo caminho real, sem duplicar nem ciclar).
            return False
        if stat.S_ISDIR(mode):
            # Diretório com nome sensível (credentials.json/) e achado;
            # desce mesmo assim p/ varrer o conteudo.
            if _is_sensitive_name(path):
                add(relative, "sensitive-file")
            return True
        if stat.S_ISREG(mode):
            process_file(path, relative, in_ignored, entry_stat)
            return False
        # Fifo/device/socket (nunca aberto: abrir fifo travaria) não é
        # limpo silencioso.
        if _is_sensitive_name(path):
            add(relative, "sensitive-file")
        else:
            add(relative, "scan-error",
                "arquivo nao regular; nao varrido")
        return False

    # Travessia iterativa com os.scandir (equivalente a os.walk com
    # onerror): rglob engolia erro de leitura de diretorio em silencio
    # e a subarvore ilegivel passava por limpa. Erro de scandir vira
    # scan-error explicito, inclusive em pasta ignorada (la, o que se
    # perde e a conferencia de nomes sensiveis) e na raiz. Pilha
    # explicita: profundidade da arvore nao depende de recursao.
    # Ordem deterministica: nomes ordenados por nivel, descendo no
    # diretorio antes dos irmaos seguintes (ordem lexicografica).
    stack: list[tuple[Path, object]] = [(root, None)]
    while stack and not truncated:
        dir_path, names = stack[-1]
        if names is None:
            try:
                with os.scandir(dir_path) as entries:
                    names = iter(sorted(entry.name for entry in entries))
            except OSError:
                # Sem ecoar a excecao: a mensagem pode trazer caminho
                # absoluto com segredo em nome de pasta.
                relative = Path(".") if dir_path == root \
                    else dir_path.relative_to(root)
                add(relative, "scan-error",
                    "erro ao ler diretorio; conteudo nao varrido")
                stack.pop()
                continue
            stack[-1] = (dir_path, names)
        try:
            name = next(names)  # type: ignore[arg-type]
        except StopIteration:
            stack.pop()
            continue
        path = dir_path / name
        if process_entry(path, path.relative_to(root)):
            stack.append((path, None))
    if truncated:
        # Truncamento nunca silencioso: quem audita precisa saber que não viu tudo.
        add(Path("."), "scan-truncated",
            f"limite de {max_files} arquivos atingido")
    if hardlink_omitted:
        add(Path("."), "scan-truncated",
            f"limite de {_MAX_HARDLINK_FINDINGS} achados hardlink "
            "atingido; demais omitidos")
    return findings


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()
