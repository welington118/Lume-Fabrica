# Diagnóstico de bloqueio de runners do GitHub Actions

**Data da auditoria:** 2026-12-16  
**Repositório:** `welington118/Lume-Fabrica`  
**Branch auditada:** `dev/fabrica-core`  
**PR:** #1 — permanece Draft; não mesclar como parte deste diagnóstico.

## Resumo

Os workflows são aceitos e criam runs/jobs, mas os jobs encerram antes de executar etapas. A evidência observada é compatível com falha anterior à execução no runner; não demonstra defeito nos testes ou no código Python.

## Evidências registradas

Runs recentes da branch `dev/fabrica-core`:

| Workflow | Run ID | Job ID | Resultado observado |
|---|---:|---:|---|
| Lume Factory Controller Tests | 49719118942 | 153158086307 | failure; lista de etapas vazia |
| Lume Fabrica Core CI | 49719118879 | 153159730639 | failure; lista de etapas vazia |
| Lume Factory Autonomous Quality Cycle | 49719118827 | 153158098755 | failure; lista de etapas vazia |
| Lume Fabrica Core CI (após documentação) | 49764714769 | 153308120481 | failure; runner_id=0; runner_name vazio; steps vazio |

Para os três jobs iniciais, a consulta de etapas retornou `steps=[]`; a tentativa de baixar logs retornou HTTP 404 / `BlobNotFound`. O job mais recente também retornou `steps=[]`, com `runner_id=0`, `runner_name=""` e label solicitada `ubuntu-latest`.

Os três workflows foram consultados individualmente e aparecem com estado `active`: `python-ci.yml`, `lume-factory-controller-tests.yml` e `lume-factory-autonomous-quality-cycle.yml`. Portanto, eles não estão desabilitados no nível do workflow.

Os workflows usam mais de um rótulo de runner: `ubuntu-latest` no CI Python e `ubuntu-24.04` nos workflows da fábrica. Portanto, não há evidência de que trocar apenas o rótulo resolva o problema.

## Estado público do serviço

Na consulta feita em 2026-12-16, a página pública de status do GitHub não apresentava incidente ativo de Actions na informação recuperada. Isso reduz a probabilidade de uma indisponibilidade global naquele instante, mas não prova que a configuração, a quota ou a disponibilidade de runners desta conta/repositório esteja correta.

- Status: https://www.githubstatus.com/
- Documentação de diagnóstico de runners: https://docs.github.com/en/actions/how-tos/manage-runners/self-hosted-runners/monitor-and-troubleshoot

## Verificações administrativas necessárias

Um proprietário ou administrador com permissões suficientes deve abrir:

1. https://github.com/welington118/Lume-Fabrica/settings/actions
   - Confirmar que GitHub Actions está habilitado.
   - Verificar políticas de execução de workflows e ações permitidas.
   - Verificar políticas de runners hospedados e self-hosted.
2. https://github.com/welington118/Lume-Fabrica/settings/actions/runners
   - Conferir se há runners registrados, habilitados e online.
   - Se houver runners self-hosted, confirmar labels compatíveis, conectividade e serviço ativo.
3. https://github.com/settings/billing
   - Conferir limites, orçamento e uso de minutos/Actions incluídos no plano.
4. Se o repositório pertencer a uma organização, verificar também as políticas de Actions e runners da organização, pois elas podem restringir as configurações do repositório.

A conexão GitHub usada nesta auditoria não disponibiliza operações administrativas para consultar ou alterar as configurações de Actions/runners/billing. Não foram alteradas permissões, billing, runners, segredos ou configurações da conta.

## Critério para retomar a validação

Depois de corrigir a configuração administrativa, executar novamente os três workflows e confirmar:

- job atribuído a runner (ID e nome não vazios);
- etapas de checkout, setup e testes presentes;
- logs recuperáveis;
- artefatos/relatórios preservados mesmo em falha;
- resultado real dos testes, sem inferir aprovação a partir de um run iniciado.

Até essas evidências existirem, o estado da validação é **BLOCKED — runner não comprovado**, não PASSED nem FAILED nos testes do projeto.

## Integridade e escopo

- Nenhum ajuste foi feito em `main` ou em branches do Lume 2.
- Nenhum PR foi mesclado.
- Nenhuma alteração de runner foi simulada.
- O registro de projetos e a allowlist do despachante não concedem autoridade de execução por si só.
