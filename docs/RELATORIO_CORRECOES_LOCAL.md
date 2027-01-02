# Lume-Fábrica — correções locais (sem publicar, custo R$ 0)

Cópia corrigida de `~/workspace/lume-fabrica/` (Fase 1) em
`~/workspace/lume-fabrica-fixes-local/`, com `fixes.patch` (6 arquivos).
Nada foi publicado no GitHub; o original não foi alterado por esta tarefa.
Código original não foi executado — só a cópia foi testada.

## Correções

1. **Scanner de segredos** (`security.py`)
   - Novos formatos: `github_pat_`, `glpat-`, Google `AIza`, Slack `xox*`,
     Stripe `sk_live_`, AWS `ASIA`, JWT, `Bearer`, chave privada
     ENCRYPTED/PGP/DSA.
   - Atribuição genérica sem aspas (`PASSWORD=...`), `client_secret:`,
     `apiKey`, `access_token` etc., com filtro de placeholder
     (`changeme`, `${VAR}`, `your-...`) p/ não marcar template/documentação.
   - Arquivo sensível pelo nome mesmo binário: `*.jks`, `*.keystore`,
     `*.p12/pfx/pem/key`, `google-services.json`, `.env` (não `.env.example`),
     `credentials.json`, `service-account*.json`, `keystore/signing.properties`.
   - Leitura com teto de 1 MiB/arquivo e `errors="ignore"` (segredo em
     binário é detectado; arquivo grande não estoura memória).
   - Symlink p/ fora da raiz não é seguido (achado `symlink-outside-root`).
   - Pasta ignorada por segmento **relativo** (antes: caminho absoluto — raiz
     sob uma pasta `build/` fazia tudo ser ignorado em silêncio).
   - Truncamento por `max_files` vira achado `scan-truncated`, nunca silencioso.

2. **Branch protection case/refs** (`security.py`)
   - Normalização: espaços, `casefold`, prefixos `refs/heads/`,
     `refs/remotes/<remote>/` e remotes convencionais `origin/`/`upstream/`.
   - Bloqueia: `MAIN`, `Play`, `master`, `refs/heads/main`,
     `refs/remotes/origin/PLAY`, `origin/main`. (`master` entrou no conjunto.)
   - Não bloqueia branch legítima: `feature/main`, `main-foo`, `dev/play-2`.
   - Limite conhecido: remote customizado abreviado (`fork/main`) só é
     reconhecido na forma completa `refs/remotes/fork/main`.
   - Branch vazia = `PolicyError`.

3. **`.gitignore`** — `*.jks`, `*.keystore`, `*.p12`, `*.pfx`, `*.pem`,
   `*.key`, `keystore.properties`, `signing.properties`,
   `google-services.json` (+ `**/`), `credentials.json`,
   `service-account*.json`, `*.db-wal/shm`.

4. **Claim atômico** (`store.py`) — antes SELECT e UPDATE em transações
   separadas (dois workers reivindicavam a mesma tarefa). Agora um único
   `UPDATE ... WHERE id=(SELECT ...) AND status='pending' RETURNING *` sob
   `BEGIN IMMEDIATE`, com `busy_timeout=10000`, `journal_mode=WAL` e
   `timeout=10s` na conexão.

5. **Retry com backoff** (`store.py`, `models.py`) — coluna `next_attempt_at`
   (com migração automática de banco antigo), espera exponencial
   30s→60s→120s… teto 1h (`retry_delay_seconds`), claim ignora tarefa em
   backoff, `fail_task(..., backoff_seconds=0)` p/ teste/decisão manual,
   tarefa esgotada nunca ganha `next_attempt_at`, recuperação de interrompida
   limpa o backoff. `Task.next_attempt_at` exposto no modelo.

6. **Validação `add_project`** (`store.py`) — tipos devem ser texto sem NUL;
   `id` slug minúsculo ≤64 sem `..`/`/`; `name` 1–120; `repository` só
   `owner/repo` (sem URL, sem `..`, sem `.git`); branch sem espaços/
   metacaracteres/`..`/`//`, não começa com `/ . -`, não é `HEAD`/`@`;
   comandos sem quebra de linha e ≤500; `local_path` ≤1000. Cadastro igual é
   idempotente; cadastro divergente com mesmo `id` levanta `ValueError` em
   vez de `INSERT OR REPLACE` sobrescrever/reapontar em silêncio.

## Testes (só na cópia)

- `tests/test_fixes.py` novo: 14 testes (branch case/refs, formatos de
  token, placeholder, arquivo sensível/binário/symlink/truncamento, claim
  concorrente com 8 workers/2+ conexões = exatamente 1 vencedor, backoff,
  validação, não-sobrescrita, migração de banco antigo, `.gitignore`).
- `tests/test_fabrica.py`: 1 linha ajustada (`backoff_seconds=0` no teste de
  limite de tentativas, que agora teria espera real).
- Resultado na cópia: **20/20 OK**. Auto-scan da cópia: **0 achados**.
- Verificação do patch: aplicado com `patch -p1` sobre cópia limpa do
  original atual em `/tmp` (inclui arquivos novos de outra frente):
  aplica limpo e **26/26 testes OK**.

## Pendente de autorização (não feito)

Publicar no GitHub (branch isolada + Draft PR), qualquer merge e a decisão
sobre recadastro divergente de projeto (hoje bloqueado por design).
