# Fábrica Lume — modelo de segurança e autonomia

## Autonomia permitida

O agente pode, dentro de um workspace temporário: decompor especificações; pesquisar documentação e repositórios públicos; gerar e editar código do projeto atribuído; executar verificações estáticas, testes e builds; operar somente em AVDs descartáveis; analisar logs, criar testes de regressão e tentar correções limitadas; preparar relatórios e Draft PRs.

## Ações proibidas sem aprovação explícita

- merge em qualquer branch protegida;
- publicação em Google Play ou outro marketplace;
- assinatura de release, alteração de keystore ou configuração de assinatura;
- leitura ou alteração de secrets, tokens de produção e credenciais;
- alteração de permissões sensíveis, política de privacidade ou coleta de dados;
- migração destrutiva de dados;
- exclusão ou enfraquecimento de testes para obter CI verde;
- alteração de billing, planos, runners globais ou configurações de organização;
- execução em dispositivo pessoal do usuário.

## Isolamento mínimo

1. Control plane do agente separado do executor.
2. Container/VM descartável por tarefa, com usuário não-root.
3. Workspace montado como único volume gravável.
4. Sem Docker socket, HOME, SSH agent, diretórios pessoais ou keystores.
5. Rede negada por padrão; allowlist apenas para fontes necessárias.
6. Limites de CPU, RAM, disco, tempo, tentativas e custo.
7. Token GitHub read-only durante análise; escrita, quando necessária, feita por serviço separado com escopo mínimo a branch de tarefa e abertura de Draft PR.
8. Validador independente verifica branch, base, arquivos alterados, diff, testes e hashes antes de aceitar patch.
9. Logs e artefatos são preservados mesmo em falha, com retenção e integridade documentadas.

## Atenção ao workflow de autocorreção existente

O arquivo `.github/workflows/lume2-ai-ci-autofix.yml` da Recovery solicita permissões `contents: write` e `pull-requests: write` no job acionado por `workflow_run`, e executa um agente com `workspace-write`. Eventos `workflow_run` exigem revisão especial porque podem executar em contexto mais privilegiado do que o workflow que produziu o evento.

Antes de ativar ou ampliar esse fluxo, realizar revisão de segurança dedicada:
- garantir que o evento de origem e o commit alvo sejam verificados por ID imutável;
- nunca executar código não confiável de PR com token privilegiado;
- restringir exatamente os caminhos editáveis e a branch de saída;
- separar coleta de logs, execução do agente e criação do PR;
- não permitir que o agente edite workflows, scripts de segurança, permissões, dependências críticas ou arquivos de release;
- usar um GitHub App/token de curta duração e escopo mínimo, emitido fora do sandbox;
- manter o agente sem acesso a secrets além da chave de inferência estritamente necessária, preferencialmente via proxy;
- exigir revisão independente e Draft PR.

Este documento não altera nem ativa o workflow. O alerta acima exige revisão dedicada; não é uma declaração de vulnerabilidade explorada.

## Definição de autonomia confiável

"Sem auxílio humano" significa execução contínua das etapas técnicas rotineiras, com recuperação limitada e relatórios automáticos. Não significa autonomia irrestrita para alterar controles de segurança, publicar software, gastar recursos sem limite ou decidir sozinho sobre privacidade e dados de usuários.

## Evidência obrigatória

Toda execução registra ID da tarefa, projeto, branch e commit base; versões e hashes das ferramentas; comandos e códigos de saída; relatórios e logs completos; APKs e SHA-256; matriz de dispositivos; falhas e bloqueios; revisão independente e riscos não resolvidos.
