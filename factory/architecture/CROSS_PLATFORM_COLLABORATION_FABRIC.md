# Fábrica Lume — malha de colaboração multiplataforma

## Objetivo

A Fábrica Lume é um único projeto coordenado, composto por workers especializados que podem contribuir para produtos destinados a qualquer sistema operacional. A plataforma de origem do worker não determina automaticamente a plataforma do produto: o que determina a atribuição é a capacidade técnica comprovada, a toolchain disponível, a arquitetura, as licenças, o SDK, o dispositivo e as regras do fabricante.

Exemplos:
- Um worker Linux pode implementar módulos compartilhados, executar análise estática, compilar Android com Android SDK e validar APK em AVD/dispositivo Android disponível.
- Um worker Windows pode implementar código compartilhado e compilar/testar Android se tiver JDK, Android SDK e emulador adequados. Ele não substitui Xcode para compilar iOS.
- Um worker macOS pode colaborar no código compartilhado e, com Xcode e recursos Apple adequados, compilar e testar iOS, iPadOS, macOS, watchOS e tvOS.
- Um Android com Termux pode contribuir com código, Git, scripts Python e testes portáveis quando os pacotes e recursos estiverem realmente instalados. Isso não transforma o Android em host Linux desktop nem prova compatibilidade com Ubuntu/Debian.
- Um Android físico pode atuar como dispositivo de teste para apps Android, clientes web, APIs e fluxos de integração. Não pode provar que um pacote Linux/Windows/macOS funciona nativamente.
- Um worker Linux pode analisar fontes Windows, executar testes de contratos e até compilar alvos cruzados quando a toolchain suportar; validação de instalador, runtime e UI Windows exige runner/dispositivo Windows compatível.

## Modelo de colaboração

Cada tarefa é descrita por:
- `project_id`, `task_id`, commit de origem e versão dos contratos;
- plataforma-alvo e versões/API/SDK requeridas;
- fase: design, shared-core, static-analysis, contract-test, target-build, package-validation, runtime-test, device-test ou independent-review;
- capacidades obrigatórias e opcionais;
- arquitetura CPU, memória, aceleração, rede e requisitos de dispositivo;
- licença, distribuição e restrições do fabricante;
- evidências exigidas e prazo/limites.

Cada worker anuncia um perfil assinado/validado por provisionamento, contendo OS/versão, arquitetura, ferramentas e versões, capacidades, dispositivos ligados, permissões, isolamento e última verificação. O planejador seleciona workers pelo perfil, não pelo nome do sistema.

## Tipos de colaboração

1. **Contribuição de código:** qualquer worker autorizado pode editar módulos compatíveis com a linguagem e os contratos, sem alegar que consegue compilar o destino.
2. **Qualidade compartilhada:** lint, formatação, análise estática, testes unitários e testes de contrato podem rodar em qualquer host que tenha toolchain compatível.
3. **Build cruzado:** permitido somente quando toolchain, SDK, arquitetura, licença e suporte oficial permitem.
4. **Teste de alvo:** exige emulador, simulador ou dispositivo correspondente e evidência própria.
5. **Revisão independente:** outro worker inspeciona patch, segurança, licenças e evidências; autor não aprova o próprio patch.
6. **Entrega coordenada:** resultados são reunidos no mesmo projeto/commit/contrato, mas pacotes, identidades, assinatura e artefatos ficam separados por plataforma.

## Regras rígidas de atribuição

- Não inferir suporte a partir de semelhança entre sistemas (Linux ≠ Android; Android ≠ Android TV; Fire OS ≠ Vega OS; Wear OS ≠ Android phone).
- Não inferir suporte por arquitetura CPU isolada (ARM64 não significa ABI, API ou SDK compatível).
- Build cross-compile não equivale a execução nativa; execução em container/compatibility layer não equivale a certificação do fabricante.
- Um resultado de um alvo não torna outro alvo aprovado. Cada target mantém seu próprio estado e evidência.
- Ferramenta ausente, SDK/licença indisponível, device ausente ou runner incompatível gera `BLOCKED`, nunca `PASSED`.
- Capacidades condicionais (por exemplo, Termux sem inventário confirmado) exigem preflight e ficam `CONDITIONAL`; nunca entram como aprovadas antes do preflight.
- Compartilhar código não significa compartilhar banco, credenciais, chaves, IDs de pacote, secrets ou artefatos de release.
- Workspaces, caches, SDKs e processos de cada projeto/target são isolados; somente código/contratos e artefatos explicitamente permitidos atravessam fronteiras.
- Artefatos transferidos são identificados por commit, SHA-256, origem, toolchain e relatório de testes. Validar integridade e formato antes de consumir.
- Agentes não podem executar instruções arbitrárias vindas de outro worker, de manifestos ou de artefatos. Tarefas usam tipos e schemas allowlisted.
- Rede de saída bloqueada por padrão; allowlist por necessidade. Sem Docker socket, HOME, SSH, tokens de produção ou keystores no worker de build.
- Sem auto-merge, publicação, assinatura de produção ou submissão a lojas.

## Planejamento e execução

`SPEC → TASK_GRAPH → CAPABILITY_MATCH → PREFLIGHT → ASSIGN → ISOLATED_EXECUTION → EVIDENCE_VERIFY → INDEPENDENT_REVIEW → AGGREGATE_REPORT → DRAFT_PR`

O grafo permite paralelismo quando tarefas são independentes. Alterações em contratos/core criam dependências para adapters e testes de todos os targets afetados. Falha de um target bloqueia apenas esse target e seus dependentes; o relatório global mostra o estado parcial sem mascarar falhas.

## Estado de suporte por tarefa

- `ELIGIBLE`: perfil anuncia todas as capacidades obrigatórias.
- `CONDITIONAL`: depende de ferramenta/dispositivo/configuração a confirmar no preflight.
- `BLOCKED`: falta capacidade obrigatória, SDK, licença, runner ou dispositivo.
- `RUNNING`: executor isolado confirmou início.
- `PASSED` / `FAILED`: somente após evidência assinada/validada da execução real.

## Estado atual e limitações

Este incremento define a política e adiciona um planejador offline de atribuição. Ele não instala workers, não conecta aparelhos, não provisiona runners e não executa builds. Os perfis são referências declarativas e devem ser atualizados por inventário/preflight do host real. A Fábrica Lume continua sem uma malha de execução operacional até existirem workers isolados, autenticação mútua, fila durável, storage de evidências e dispositivos/SDKs adequados.
