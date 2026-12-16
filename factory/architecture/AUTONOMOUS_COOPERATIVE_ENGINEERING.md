# Fábrica Lume — engenharia cooperativa autônoma

## Objetivo
Evoluir o mesmo produto em paralelo para múltiplos sistemas e versões, maximizando o reaproveitamento seguro de código, ferramentas, testes, conhecimento técnico e capacidade computacional. A origem do worker não limita sua contribuição: a atribuição depende de capacidades observadas e preflight recente.

## Ciclo cooperativo
1. Entender: converter objetivo em especificação, critérios de aceitação e riscos.
2. Descobrir: identificar plataformas, versões, SDKs, toolchains, arquiteturas, licenças e dispositivos.
3. Decompor: gerar grafo DAG de tarefas com dependências explícitas e grupos paralelos.
4. Atribuir: selecionar múltiplos workers por capacidade, carga, custo, confiança e proximidade do alvo.
5. Preparar: provisionar workspace efêmero, verificar ferramentas e validar acesso mínimo.
6. Executar: workers implementam tarefas independentes em paralelo; dependências aguardam resultados anteriores.
7. Compartilhar: publicar contratos, patches e artefatos permitidos com SHA-256, commit, toolchain e proveniência.
8. Integrar: combinar contribuições sem sobrescrever alterações concorrentes; conflitos voltam para resolução isolada.
9. Validar: executar testes estáticos, unitários, integração, builds e testes reais específicos por alvo/versão.
10. Aprender: registrar falhas reproduzíveis e soluções verificadas em memória técnica versionada, sem segredos.
11. Revisar: workers independentes revisam código, segurança, privacidade, licenças e evidências.
12. Entregar: produzir relatório consolidado e Draft PR por unidade de mudança.

## Cooperação entre plataformas e versões
- Um módulo compartilhado pode ser implementado num host e consumido por vários alvos, se contratos e dependências forem neutros.
- Adapters nativos permanecem específicos de cada OS, API e versão.
- Mudança em contrato/core dispara análise de impacto e testes para todos os targets dependentes.
- Correções podem ser propostas para versões anteriores por backport, mas cada backport é compilado e testado separadamente.
- Uma versão legada nunca herda automaticamente o estado de aprovação da versão atual.
- Um worker pode contribuir para qualquer alvo quando a ferramenta permite; só o ambiente/dispositivo correto prova o runtime final.

## Política de autonomia
Automatizável sem aprovação individual por tarefa: análise, planejamento, geração de branches, edição em sandbox, lint, testes, builds, tentativas limitadas de correção, comparação de resultados, relatórios e Draft PRs.

Exigem autorização ou controle humano explícito: acesso a dados pessoais, permissões privilegiadas, alteração de secrets/contas/runners, custos pagos, licenças/termos novos, assinatura de produção, publicação em lojas, distribuição externa, exclusão de dados, mudanças irreversíveis e merge em branches protegidas.

A revisão humana pode ser reduzida para exceções e decisões de alto impacto; não deve ser removida de ações irreversíveis ou de risco elevado.

## Recuperação e otimização
- Repetir somente falhas transitórias, com backoff, limite de tentativas e orçamento por tarefa.
- Falhas determinísticas geram relatório e bloqueiam apenas dependentes do target afetado.
- Escolher worker por compatibilidade comprovada, fila, recursos, custo e histórico de confiabilidade; nunca por suposição de OS.
- Cache isolado por projeto, target, arquitetura, toolchain e hash de dependências.
- Medir duração, taxa de sucesso, flakiness, consumo, regressões, cobertura e custo.
- Otimizações só são aceitas quando benchmarks reproduzíveis mostram ganho sem regressões.
- Evitar ciclos infinitos: limite de iterações, tempo, orçamento e tamanho de diff.

## Contrato de evidências
Toda execução real registra task/run ID, projeto, target, versão OS/API, worker provisionado, commit, toolchain/SDK, início/fim, comandos permitidos, resultado, logs, testes, SHA-256 dos artefatos e proveniência. PASSED só pode ser atribuído após verificação das evidências exigidas. Planejamento, simulação e ausência de logs nunca equivalem a execução.

## Estado de implementação
Este incremento adiciona um planejador de grafo cooperativo com validação de dependências, ordenação topológica e grupos de paralelismo. Ele ainda é PLAN_ONLY: não provisiona nem contata workers, não executa código e não oferece fila distribuída. A autonomia operacional depende de hosts isolados, inventário real, autenticação, executor, storage durável e dispositivos/SDKs. Até esses componentes existirem, nenhum worker declarativo deve ser apresentado como online.
