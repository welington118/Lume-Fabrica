# Fábrica Lume — inventário de capacidades e roteiro de habilidades

**Data da inspeção:** 2026-12-12  
**Repositório:** `welington118/Lume2-Launcher`  
**Base inspecionada:** `factory/github-native-quality-cycle-2026-12-12`  
**Commit-base:** `55bc8afae7ae1a88fe5949a3cf070efe35e31a79`  
**Escopo:** inventário estático da Fábrica Lume; não representa execução ou aprovação de CI.

## 1. Resumo executivo

A Fábrica Lume já possui uma fundação considerável de planejamento, políticas, validação, identidade de workers e coordenação local. Entretanto, ainda não é uma fábrica autônoma operacional: os componentes centrais de worker, dispatch, execução isolada e reparo automático permanecem descritos como contratos, validadores ou planejadores offline.

A prioridade não é criar mais planejadores isolados. É conectar as peças existentes por uma implementação operacional pequena, segura e verificável: primeiro um agente único em sandbox descartável; depois workers autenticados, fila durável, verificação independente e paralelismo.

## 2. Inventário observado

A árvore da branch inspecionada contém 24 scripts Python, 26 arquivos de teste e 22 documentos de arquitetura. A contagem é da listagem dos diretórios, não uma auditoria linha a linha de todos os arquivos.

| Área | Implementação encontrada | Maturidade observada |
|---|---|---|
| Controlador e projetos | controlador da fábrica, fila local e gerador Android | Parcial; confirmar fluxos e testes em CI |
| Catálogo multiplataforma | matriz de SO, fontes oficiais, monitor e validador | Descoberta/validação; não prova builds |
| Manifesto unificado | schema, exemplo, validador e testes | Contrato e validação local |
| Planejamento cooperativo | DAG, dependências, atribuição por capacidade e lotes paralelos | PLAN_ONLY |
| Inventário de workers | preflight de host e matriz de capacidades | Somente leitura; não registra workers |
| Identidade e confiança | desafio Ed25519, registro e política de chaves | Verificadores offline; sem gateway operacional |
| Autorização | RBAC fail-closed e contratos de mensagem | Avaliação local; origem dos dados precisa ser autenticada |
| Autenticação de mensagens | Ed25519, nonce e proteção anti-replay | Biblioteca/CLI local; sem serviço de rede |
| Reserva de tarefas | leases SQLite, idempotência, locks e fencing token | Host único; não é fila/lease distribuída |
| Diagnóstico | classificador de falhas e plano de reparo limitado | Diagnóstico/planejamento; não aplica patches |
| Controle de tentativas | ledger de tentativas e cadeia de auditoria | Persistência local; checkpoint externo ainda necessário |
| Qualidade no GitHub | controlador de qualidade, logs, relatório e hashes | Workflow criado; execução real ainda precisa ser comprovada |

### 2.1 Evidências de limites importantes

- O planejador cooperativo e o planejador de lotes não contatam workers nem executam tarefas.
- O protocolo de mensagens não é um broker nem um listener de rede.
- A autenticação Ed25519 verifica mensagens worker localmente; a emissão de nonce e a confiança dos snapshots ainda dependem de um canal externo autenticado.
- O ledger de leases é SQLite local e não fornece consenso ou coordenação distribuída.
- O planejador de reparo não aplica alterações ao código.
- O ciclo de qualidade atual verifica sintaxe Python, testes da fábrica, catálogo, manifesto, política, planejamento, preflight, CLIs e JSON. Ele não executa a suíte Gradle do Lume 2, builds Android, testes de emulador/aparelho, análise de segurança abrangente ou SBOM.
- O workflow de qualidade está configurado para push em `factory/**` e PRs cujo destino seja `factory/**`; pushes diretos em `dev/**` não são cobertos por esse gatilho.
- Artefatos do workflow têm retenção de 90 dias, não retenção permanente.
- Um job sem runner/steps/logs deve ser classificado como BLOCKED, não como teste aprovado ou falha de código.

## 3. Habilidades que ainda faltam

| Habilidade | Situação | Entrega necessária |
|---|---|---|
| Agente de engenharia que lê Issue e altera código | Ausente como runtime integrado | Adaptador de agente + modelo configurável |
| Interface de modelos | Ausente no núcleo operacional | Interface comum para API e modelos locais, sem fixar fornecedor |
| Catálogo de habilidades executáveis | Ausente | Skills versionadas, documentação, testes e proveniência |
| Sandbox de execução | Ausente como worker operacional | Container/VM efêmero, sem credenciais de produção e com limites |
| Worker real e heartbeat | Ausente | Serviço de worker com identidade, capacidade e saúde verificadas |
| Gateway/control plane | Ausente | Serviço autenticado para registro, nonce, autorização, leases e revogação |
| Dispatch real | Ausente | Entrega de tarefas a workers elegíveis e retorno autenticado |
| Aplicação segura de patches | Ausente | Workspace descartável, diff limitado, snapshot e rollback |
| Verificação independente | Parcial em política; sem serviço implantado | Revisor separado do autor, testes e checagem de proveniência |
| Fila e storage compartilhados | Ausente | Persistência durável, backups e proteção contra rollback |
| Arquivo permanente | Ausente | Storage imutável/WORM ou equivalente, com recuperação testada |
| Testes Android reais na fábrica | Parcial em workflows específicos | Gradle, SDK, emulador e aparelho compatível |
| Segurança e SBOM no ciclo | Política descrita; execução não integrada | SAST, dependências, licenças, SBOM e relatórios verificáveis |
| Aprendizado validado | Política descrita; pipeline ausente | Descoberta, avaliação, aprovação técnica e registro de skills |

## 4. Habilidades reutilizáveis para avaliar

Nenhuma ferramenta abaixo deve ser considerada instalada ou integrada apenas por estar listada. A adoção exige pin de versão/commit, licença, dependências, compatibilidade, sandbox e teste de aceitação.

| Projeto | Uso proposto | Licença observada | Decisão |
|---|---|---|---|
| OpenHands | Runtime/orquestração de agentes e automações GitHub | MIT no repositório upstream | Avaliar primeiro para arquitetura de agente e automações self-hosted |
| mini-SWE-agent | Agente compacto para transformar Issues em alterações/testes | MIT | Avaliar como worker de codificação isolado; upstream recomenda mini em vez do SWE-agent clássico |
| Aider | Edição de código com integração Git e testes | Apache-2.0 indicada no repositório upstream consultado | Avaliar como ferramenta de edição assistida, não como coordenador |
| SWE-ReX | Execução de agentes em ambientes isolados | MIT indicada no ecossistema SWE-agent | Avaliar como referência/alternativa para sandbox |
| OSS Review Toolkit (ORT) | Análise de dependências, licenças, política e SBOM CycloneDX/SPDX | Apache-2.0 | Avaliar integração de compliance no CI |
| F-Droid | Políticas Android, proveniência, build reproduzível e revisão de anti-features | Ferramentas e repositórios têm licenças próprias | Usar documentação e ferramentas específicas; verificar cada componente separadamente |

Fontes upstream consultadas em 2026-12-12:
- OpenHands: https://github.com/OpenHands/OpenHands
- mini-SWE-agent: https://github.com/SWE-agent/mini-swe-agent
- Aider: https://github.com/Aider-AI/aider
- SWE-ReX: https://github.com/SWE-agent/SWE-ReX
- ORT: https://github.com/oss-review-toolkit/ort
- F-Droid: https://f-droid.org/docs/

## 5. Arquitetura-alvo

1. **Issue intake:** receber Issue, falha de CI ou tarefa agendada e capturar commit-base, escopo e critérios de aceitação.
2. **Planner:** decompor a tarefa em DAG, identificar dependências, risco e capacidades necessárias.
3. **Skill resolver:** selecionar apenas habilidades versionadas, testadas e permitidas para a tarefa.
4. **Worker broker:** reservar worker elegível por capacidade, confiança, carga e recurso exclusivo.
5. **Sandbox:** criar workspace efêmero a partir de commit fixo, com rede e permissões mínimas.
6. **Agent runtime:** pesquisar, editar e executar somente comandos permitidos; limites de tempo, iterações e tamanho de diff.
7. **Evidence collector:** preservar logs, testes, artefatos, hashes, versões de toolchain e proveniência mesmo em falha.
8. **Independent verifier:** executar novamente os gates e revisar diff/licenças/segurança sem confiar no resultado declarado pelo autor.
9. **GitHub publisher:** criar branch DEV e PR Draft com relatório completo.
10. **Knowledge builder:** registrar solução reproduzida, skill, versão e testes; nunca armazenar tokens, segredos ou dados pessoais.

## 6. Formato proposto para skills

Cada habilidade futura deve ter uma pasta própria, por exemplo `factory/skills/android-gradle-diagnostics/`, contendo:

- `SKILL.md`: finalidade, quando usar, pré-requisitos, passos e limites.
- `skill.json`: ID, versão, plataforma, capacidades, dependências e licença.
- `tests/`: fixtures e testes determinísticos.
- `sources.json`: URL upstream, release/tag, commit imutável, SPDX e data de verificação.
- `compatibility.json`: sistemas, SDKs, toolchains e versões testadas.
- `evidence/`: resultados reproduzíveis e hashes, sem segredos.

Uma skill só passa a AVAILABLE depois de validar origem, licença, dependências, segurança, testes e compatibilidade. Atualização de upstream cria uma nova versão da skill; não substitui silenciosamente a versão anteriormente validada.

## 7. Roteiro priorizado

### Fase 0 — Inventário e contratos (esta entrega)
- Mapear capacidades existentes e lacunas.
- Evitar duplicar módulos já implementados.
- Definir níveis de maturidade e critérios de aceitação.

### Fase 1 — Registro de skills e proveniência
- Criar catálogo versionado de skills.
- Adicionar validador, schema e testes.
- Automatizar verificação de licença, commit pin, dependências e compatibilidade.
- Não executar skill desconhecida automaticamente.

### Fase 2 — Primeiro worker real, isolado e local/CI
- Escolher um agente após benchmark comparativo.
- Criar sandbox descartável e interface de modelo.
- Permitir apenas tarefas de baixo risco em repositório de teste.
- Gerar diff e evidências; sem acesso a secrets ou branches protegidas.

### Fase 3 — Gateway e execução distribuída
- Implementar serviço autenticado independente.
- Ligar identidade, nonce, RBAC, leases, revogação e audit trail a storage durável.
- Aplicar fencing no worker e no recurso real.
- Adicionar quotas, limites, isolamento de rede e monitoramento.

### Fase 4 — Ciclo Issue → patch → teste → Draft PR
- Aplicar correções limitadas em branches DEV.
- Rodar teste focal, regressão, build e verificação independente.
- Criar Draft PR com evidência completa.
- Máximo de duas tentativas por falha; bloquear quando faltar evidência.

### Fase 5 — Especialistas e paralelismo
- Separar pesquisador, implementador, QA, segurança/licenças e revisor.
- Ativar paralelismo apenas com workspace e recursos exclusivos.
- Integrar resultados por contratos e hashes.

### Fase 6 — Expansão multiplataforma
- Adicionar runners e dispositivos reais por alvo.
- Android primeiro; depois Windows/Linux/macOS, iOS e plataformas wearable/TV somente com SDK, licença e hardware adequados.
- Não inferir runtime a partir de build cruzado.

## 8. Critérios para declarar autonomia operacional

A fábrica só poderá ser chamada de operacional quando demonstrar, com evidências:

- Receber uma Issue real sem prompt manual adicional.
- Planejar e selecionar skills compatíveis.
- Criar workspace isolado a partir de commit conhecido.
- Implementar uma alteração pequena sem tocar em arquivos fora do escopo.
- Executar testes e preservar evidências em sucesso e falha.
- Detectar regressões e parar após o limite de tentativas.
- Obter aprovação independente do diff e dos artefatos.
- Criar PR Draft na branch DEV correta.
- Recuperar o estado e reproduzir a execução por IDs, commits e hashes.
- Repetir o processo em pelo menos duas tarefas distintas sem intervenção operacional.

## 9. Limites de governança

- Trabalho somente em branches DEV isoladas; preservar a base Recovery e nunca modificar `main` ou branches PLAY.
- PRs sempre Draft; sem merge, release, assinatura de produção ou publicação automática.
- Não alterar secrets, credenciais, permissões, billing ou runners globais.
- Não instalar nem executar código remoto não revisado.
- Não enfraquecer testes, cobertura ou gates para obter aprovação.
- Ausência de runner, SDK, licença, dispositivo ou log é BLOCKED, nunca PASSED.
- Nenhuma ferramenta ou agente recebe acesso irrestrito ao repositório ou ao ambiente host.

## 10. Próxima implementação recomendada

A próxima entrega deve ser a Fase 1: catálogo de skills com schema, validador, proveniência imutável, política de licenças e testes. Em paralelo, preparar um benchmark isolado de OpenHands versus mini-SWE-agent para uma Issue de baixo risco. Não instalar nem habilitar workers remotos até a sandbox e o gateway passarem pela revisão de segurança.
