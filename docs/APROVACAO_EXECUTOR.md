# Fluxo de aprovação + ExecutorAdapter (desenho local, não publicado)

## Aprovação: approve / reject / retry

```text
tarefa ──request_approval(action, payload)──> waiting_approval (pending)
  approve ──> tarefa pending; aprovação válida 1x, só p/ mesmo action+hash
  reject  ──> tarefa blocked (motivo obrigatório, vira error da tarefa)
  retry   ──> tarefa pending, attempts=0, motivo registrado; teto de 3
              retries idênticos — o 4º vira reject/blocked (anti-loop)
  expirou ──> status expired; aprovar depois é erro, pedir de novo
```

Regras: decisão única (segunda decisão = erro), `decided_by` obrigatório,
motivo obrigatório em reject/retry, pedido idêntico pendente retorna o mesmo
id, aprovação é consumida **antes** de executar (crash não reusa decisão
humana) e fica vinculada ao hash SHA-256 do payload (instrução, workdir,
arquivos, modelo, custo máximo, timeout) — mudar qualquer campo exige nova
aprovação. CLI: `approvals`, `approve|reject|retry <id> --by <nome>
[--reason ...]`. Banco antigo (Fase 1) é migrado no lugar (colunas novas).

## ExecutorAdapter: mock / aider / opencode

Contrato único (`executors.py`, só stdlib): `ExecutionRequest` →
`ExecutionResult(status, evidence, error)`. Evidência obrigatória sempre:
argv redigido, exit code, stdout/stderr truncados e sem segredos, início/fim,
duração, `timed_out`, arquivos alterados (+ flag se a lista é conhecida) e
custo. **Custo desconhecido é `None`, nunca zero disfarçado**
(`cost_source`: `zero|reported|unknown|not_run`).

- **Custo zero por padrão:** `max_cost_usd=0`; executor com custo
  metered/unknown (aider/opencode dependem do modelo) é bloqueado **antes**
  de spawnar, salvo `allow_unknown_cost=True` explícito. Custo reportado
  acima do limite ⇒ resultado não aceito (`blocked_cost`).
- **Timeout obrigatório** 1–3600 s; timeout vira evidência com saída parcial.
- **Sem shell:** argv tupla; arquivos fora do workdir são rejeitados.
- **mock:** determinístico, sem subprocesso, custo zero — testes e dry-run.
- **aider:** adapter local fiel e fail-closed (detalhe abaixo).
- **opencode:** adapter local fiel e fail-closed (detalhe abaixo).
- Binário ausente ⇒ `unavailable`, nada é instalado. Flags/permissões
  conferidas na documentação oficial em 2026-12-22; **nenhum dos dois
  foi instalado/executado** — conferir `--help`/config da versão pinada
  antes do primeiro uso real autorizado.
- `run_gated(store, adapter, request)`: sem aprovação consumível para
  action+payload exatos, solicita aprovação e retorna `waiting_approval`
  sem executar; com aprovação, consome e executa uma vez.

## Limites honestos

Não prova execução real de aider/opencode, custo real, nem qualidade de
código gerado. `files_changed` só é conhecido com provider injetado (ex.:
`git status` futuro). Publicar este diff (branch/PR) é item de permissão.

## Evidência de workspace isolado (`workspace_evidence.py`, 2026-12-22)

`files_changed` não depende mais de provider futuro tipo `git status`:
`snapshot_workspace` tira hashes SHA-256 antes/depois (ignore de
VCS/cache/build, tetos de quantidade/tamanho/profundidade, symlink nunca
seguido, arquivo sensível — `.env`, chaves, credenciais — nunca lido nem
hasheado, segredo em caminho redigido no relatório) e `diff_snapshots`
devolve criados/modificados/removidos/não verificados.
`prepare_isolated_copy`/`IsolatedWorkspace` fazem a cópia temporária de
trabalho verificada por hash (sensível/symlink/especial excluídos e
listados; snapshot truncado ou arquivo acima do teto recusa a cópia em
vez de copiar parcial). Integração: `changed_files_provider(before)`
para `SubprocessExecutor(changed_files=...)` e `apply_workspace_diff`
para `ExecutionEvidence`; diff incompleto vira
`files_changed_known=False`, nunca lista parcial fingindo completa.

Limite honesto: isto é evidência de arquivos + cópia de trabalho, não
autonomia real, não compilação Android e não isolamento de
rede/processo. Nenhum comando é executado por este módulo; executor
real continua atrás de aprovação, custo zero e autorização de Welington.

## Operação simulada ponta a ponta (`simulated_operation.py`, 2026-12-22)

Fecha o ciclo aprovação → executor → evidência sem executor real:
`SimulatedWorkspaceExecutor` (mock, custo zero, sem subprocesso/rede)
aplica um plano declarativo de arquivos (`write`/`delete` de texto,
tetos de 100 operações / 1 MiB por arquivo / 4 MiB total) somente dentro
da cópia temporária de `SimulatedIsolatedOperation`/`IsolatedWorkspace`.
O hash SHA-256 do plano entra no payload da aprovação
(`SimulatedExecutionRequest`): aprovar um plano não autoriza outro, sem
aprovação nada escreve e a aprovação continua de uso único. Snapshot
antes/depois da cópia gera o diff completo (criados/modificados/
removidos/não verificados) e snapshot da origem prova que ela nunca foi
alterada (com arquivo sensível na origem a prova fica incompleta de
propósito — sensível nunca é lido/hasheado). Caminho absoluto, `..`,
symlink de alvo/ancestral, arquivo sensível e pasta ignorada pela
evidência (`.git`/`build`/cache) são recusados antes de aplicar
qualquer operação (plano atômico) e registrados na evidência; falha de
E/S no meio desfaz o aplicado (rollback). Conteúdo nunca entra na
evidência, só hash/tamanho e caminho redigido.
`run_simulated_operation` exercita o ciclo com aprovação simulada local
(`simulacao-local`), e `tools/simulacao_e2e_mock.py` inclui sucesso +
tentativa de escape recusada.

Limite honesto: é SIMULAÇÃO, não autonomia real — não instala/executa
aider/opencode, não compila Android, não publica nada e não isola
rede/processo. O confinamento vale para este executor declarativo, que
só sabe escrever/apagar dentro da cópia; processo externo futuro
continuaria precisando de isolamento próprio e da autorização de
Welington.

## Pipeline Android MOCK (`android_mock_pipeline.py`, 2026-12-22)

Etapas fiéis de um build sem compilar nada: preparar workspace isolado,
aplicar plano aprovado, "compilar" simulado gerando artefato placeholder
`artefatos-simulados/<app>-debug-SIMULADO.txt` (hash/tamanho na
evidência, conteúdo determinístico com aviso explícito), coletar log
redigido com teto e registrar resultado estruturado. A spec declarativa
entra no payload da aprovação por hash SHA-256 (uso único); spec que
peça declarar APK real, variant `release`, plano fora da cópia, colisão
com o caminho do artefato ou artefato preexistente é recusada antes de
aplicar (atômico, registrado). Falha simulada injetável por etapa
(`fail_at`) ou falha de E/S desfaz plano + artefato (rollback) e o diff
final prova a cópia idêntica ao início; origem provada intacta por
snapshot. `tools/simulacao_e2e_mock.py` inclui sucesso + falha com
rollback.

Limite honesto: é SIMULAÇÃO de pipeline, não compilação Android — não
prova que o projeto compila, não gera APK instalável, não executa
Gradle/SDK/testes e não publica nada. Compilação real continua exigindo
executor/SDK aprovado e autorização de Welington.

## Adapter aider local fiel (`AiderExecutor`, 2026-12-22)

Primeiro executor real desenhado a partir da comparação oficial de
executores (aider Apache-2.0, menor superfície), ainda **sem instalar
nem executar** nada. Argv exato, sem shell e sem `--yes-always`
(prompt de confirmação estoura no timeout em vez de auto-aprovar
criar/adicionar arquivo fora do escopo):

```text
aider --no-auto-commits --no-dirty-commits --no-suggest-shell-commands
      --analytics-disable --no-check-update
      --model ollama_chat/<modelo-local> --message <instrução> <files...>
```

Gate eliminatório (`preflight`, antes de spawnar e antes de pedir/
consumir aprovação no `run_gated` — decisão humana não fura o
critério): sem `IsolationProof` com processo isolado E rede isolada E
referência de evidência de quem montou o sandbox, recusa com
`blocked_policy` mesmo com opt-in de custo. Cópia de arquivos não é
sandbox. Também recusa: workdir diferente da cópia isolada declarada
(`isolated_root`), modelo que não seja local `ollama_chat/<modelo>`
(sem provider pago nem fallback remoto), escopo vazio/duplicado e
arquivo do escopo sensível, symlink, diretório ou inexistente na
cópia. Escopo de edição = somente `ExecutionRequest.files`; se a
evidência de arquivos alterados é conhecida e algo fora do escopo
mudou (criado inclusive), o resultado não é aceito
(`blocked_policy`, evidência preservada, cópia descartável).
Ambiente limpo por allowlist (`clean_aider_environment`): só
PATH/LANG/LC_ALL/TZ herdados, HOME/XDG dentro da cópia (sem
`.aider.conf`/`.env` do usuário), único endpoint
`OLLAMA_API_BASE=http://127.0.0.1:11434`, sem chave de provider pago,
token git/SSH/cloud nem identidade git. Binário ausente ⇒
`unavailable` honesto, nada é instalado. Custo segue `METERED` no
contrato: modelo local é exigência de política, mas custo zero só é
declarado com evidência da execução.

Limite honesto: adapter pronto não é autonomia — aider não instalado,
modelo local não baixado, isolamento de processo/rede ainda não
existe nesta máquina (por isso o gate recusa hoje), qualidade de
edição de modelo local pequeno não provada e flags a reconferir no
`--help` da versão pinada. Instalar/usar continua decisão e
autorização separada de Welington; esta mudança é só local e não vai
para a branch escopo A sem nova autorização.

## Probe de isolamento bubblewrap (`isolation_probe.py`, 2026-12-22)

Código do desenho de isolamento (bubblewrap primário): monta o argv
exato (`--unshare-all --disable-userns --die-with-parent
--new-session --clearenv`, ambiente só allowlist, sistema read-only,
cópia isolada como único `/work` rw, socket Unix do modelo como único
canal, **sem `--share-net` nunca**, sem bind do HOME real), prepara
canários irmão/HOME (conteúdo aleatório, só hash entra no relatório),
script interno com os 10 testes negativos/positivo (canários
ausentes, escrita fora negada, symlink p/ fora ausente, rede externa/
DNS negados, loopback do host negado, canal do modelo ok, processos
do host invisíveis, ambiente/sockets limpos, userns/mount negados,
escrita dentro ok) e inodes de namespace dentro vs. fora.
`run_isolation_probe` usa runner injetável, grava relatório JSON
estruturado (argv + hash, checks, namespaces, hashes dos canários
antes/depois, timestamp America/Sao_Paulo, vínculo de uso único
cópia+argv do executor+relatório) e só gera `IsolationProof` com
tudo verde — qualquer check vermelho, namespace igual ao host,
canário alterado, saída malformada, timeout ou exceção é
fail-closed sem prova.

Limite honesto: nesta rodada o probe foi testado só com runner
falso — bubblewrap **não foi executado**, nenhum sandbox real foi
montado e nenhuma prova real existe ainda. A primeira execução real
(`subprocess_runner`) exige autorização específica de Welington,
assim como instalar aider/modelo. Esta mudança é só local e não vai
para a branch escopo A sem nova autorização.

## Adapter opencode local fiel (`OpenCodeExecutor`, 2026-12-22)

Segundo executor da comparação oficial (opencode MIT), ainda **sem
instalar nem executar** nada. Argv exato, sem shell e sem `--auto`
(que autoaprova tudo que não estiver explicitamente negado):

```text
opencode run <instrução> --standalone --format json
         --model ollama/<modelo-local> --file <arquivo>...
```

Mesmo gate eliminatório do aider (`preflight`, antes de spawnar e
antes de pedir/consumir aprovação): sem `IsolationProof` com processo
isolado E rede isolada E evidência, recusa com `blocked_policy` mesmo
com opt-in de custo. Também recusa: workdir diferente da cópia isolada
declarada, versão não pinada (`pinned_version='X.Y.Z'` obrigatório —
linhas v1/v2 mudam flag/config), modelo que não seja local
`ollama/<modelo>` (sem provider pago/free tier nem fallback remoto),
escopo vazio/duplicado e arquivo sensível, symlink, diretório ou
inexistente na cópia. Como a política padrão do opencode permite
`external_directory` e shell amplo, a Fábrica gera a config de
permissões **deny-first** (`opencode_permission_config`): tudo negado
por padrão (inclusive MCP/ferramenta fora da lista), `bash`,
`external_directory`, webfetch/websearch/codesearch, task, skill e
LSP negados, leitura liberada dentro da cópia e `edit` só nos
arquivos do escopo aprovado. A config vai por ambiente limpo
allowlist (`clean_opencode_environment`, sem chave paga/token, HOME/
XDG dentro da cópia, config do usuário não herdada), sem escrever
arquivo na cópia. `--file` é contexto, não escopo rígido: se a
evidência de arquivos alterados é conhecida e algo fora do escopo
mudou, o resultado não é aceito (`blocked_policy`). Custo dos eventos
`--format json` é lido no `parse_cost` (maior valor; negativo/NaN =
malformado, nunca aceito); custo segue `METERED` no contrato. Binário
ausente ⇒ `unavailable` honesto, nada é instalado.

Limite honesto: adapter pronto não é autonomia — opencode não
instalado, modelo local não baixado, isolamento de processo/rede
ainda não existe nesta máquina (por isso o gate recusa hoje),
qualidade de edição de modelo local pequeno não provada e
flags/formato de config a reconferir na versão pinada. Instalar/usar
continua decisão e autorização separada de Welington; esta mudança é
só local e não vai para a branch escopo A sem nova autorização.
