# Lume App Factory — fundação multiplataforma

A Fábrica Lume é a plataforma de engenharia para criar e manter aplicativos independentes para as principais famílias de sistemas operacionais comercializadas. O Lume 2 Launcher continua sendo o primeiro produto Android acompanhado; a fábrica não deve transformar o launcher em um aplicativo monolítico nem misturar fontes, IDs, versões ou dados de outros produtos.

## Registro e autorização de projetos

Cada projeto que pode receber tarefas deve declarar seu repositório GitHub no manifesto `factory/projects/<project-id>.json`, no campo `repository` (`owner/name`). O despachante só aceita destinos presentes nesses manifestos; repositórios não registrados, inclusive o próprio repositório da fábrica, são rejeitados. Registrar um projeto não concede permissão de escrita: os perfis continuam declarativos e a execução exige atestação de runtime e controles externos.

## Cobertura de mercado

O objetivo é descobrir e testar versões atuais, versões anteriores ainda suportadas e versões legadas ainda utilizadas, quando houver SDK e caminho técnico/legal de distribuição. A matriz inclui:

- **Desktop:** Windows, macOS, Linux (Ubuntu, Debian, Fedora, Arch, openSUSE e derivadas) e ChromeOS.
- **Mobile/tablet:** Android (incluindo variantes OEM), iOS e iPadOS.
- **Smartwatch:** Wear OS, watchOS, Garmin Connect IQ, Fitbit, Zepp OS, plataformas wearable Huawei e SDKs oficiais de outros fabricantes.
- **Smart bands:** Xiaomi, Amazfit, Huawei, Fitbit, Garmin e outros fabricantes, somente por SDK público e deploy oficialmente documentado; caso contrário, app companheiro ou integração suportada.
- **Smart TV/streaming:** Android TV/Google TV, Fire TV/Fire OS, Apple tvOS, Samsung Tizen, LG webOS, Roku OS, VIDAA, Titan OS, Whale OS e outras plataformas com SDK oficial.

Consulte `factory/platforms/platform-matrix.yml`, `factory/platforms/VERSION_COVERAGE_POLICY.md` e o catálogo vivo em `factory/catalog/`. O monitor de fontes oficiais roda mensalmente; mudanças exigem revisão antes de atualizar versões ou declarar compatibilidade. Não existe promessa de compatibilidade universal: cada versão recebe um nível de suporte com evidências.

## Política de versões

1. Versão estável atual.
2. Versões anteriores ainda suportadas pelo fabricante.
3. Versões legadas ainda presentes no mercado, com perfil de compatibilidade opt-in.
4. Betas/prévias em trilha isolada, sem bloquear a linha estável.

Cada versão precisa registrar fabricante, versão/API/SDK, ciclo de vida, toolchain, arquitetura, modelos, formato de pacote, restrições de distribuição, fonte oficial, data de consulta e evidências. Uma versão sem SDK, dispositivo, licença ou runner disponível fica BLOCKED, nunca PASSED.

## Templates existentes

- `factory/templates/windows-dotnet/`: starter Windows WPF/.NET.
- `factory/templates/linux-gtk/`: starter Linux GTK 4/CMake.
- `factory/templates/android-kotlin/`: template Android inicial.
- `factory/templates/wear-os/`: starter Wear OS nativo.
- `factory/templates/android-tv/`: starter Android TV/Google TV.
- Outras plataformas exigem templates e pipelines próprios após descoberta de SDK oficial.

## Projeto único multiplataforma

A Fábrica Lume usa uma especificação canônica por produto e coordena um núcleo de domínio compartilhado com contratos versionados, serviços compartilhados, adaptadores de sistema e experiências nativas por alvo. Um projeto pode gerar vários pacotes independentes sem duplicar requisitos e regras de negócio. Não significa um único binário universal: cada sistema mantém SDK, interface, permissões, pacote, assinatura e testes próprios.

- Arquitetura: `factory/architecture/UNIFIED_MULTIPLATFORM_ARCHITECTURE.md`.
- Contrato JSON Schema: `factory/contracts/unified-project.schema.json`.
- Pipeline coordenado: `factory/pipelines/unified-multiplatform-project.yml`.
- Malha de colaboração: `factory/architecture/CROSS_PLATFORM_COLLABORATION_FABRIC.md`.
- Perfis de workers e capacidades: `factory/orchestration/worker-capability-matrix.json`.
- Planejador de atribuição por capacidade: `factory/scripts/plan_cross_platform_work.py`.
- Engenharia cooperativa autônoma: `factory/architecture/AUTONOMOUS_COOPERATIVE_ENGINEERING.md`.
- Planejador de grafo cooperativo e grupos paralelos: `factory/scripts/plan_cooperative_workflow.py`.
- **Novo planejador de lotes paralelos com dependências, limites por plataforma e recursos exclusivos:** `factory/scripts/plan_parallel_batches.py`, schema `factory/orchestration/parallel-batch-plan.schema.json`, testes `factory/tests/test_parallel_batches.py` e limites `factory/architecture/PARALLEL_WORKSTREAM_SCHEDULING.md`.
- Workflow-exemplo: `factory/orchestration/cooperative-workflow.example.json`.
- Preflight local somente leitura: `factory/scripts/worker_preflight_inventory.py`.
- Contrato do inventário: `factory/orchestration/worker-inventory.schema.json`.
- Protocolo de confiança/registro: `factory/architecture/WORKER_INVENTORY_AND_TRUST_PROTOCOL.md`.
- Contratos seguros de tarefa e handoff: `factory/orchestration/task-envelope.schema.json`, `factory/orchestration/artifact-handoff.schema.json`.
- Validador offline e testes: `factory/scripts/validate_execution_contracts.py` e `factory/tests/test_execution_contracts.py`.
- Arquitetura do executor seguro (contratos; sem executor operacional): `factory/architecture/SECURE_EXECUTION_CONTRACTS.md`.
- Planejador de despacho por confiança/capacidade (somente plano): `factory/scripts/plan_worker_dispatch.py`.
- Contrato de entrada do despacho: `factory/orchestration/worker-dispatch-input.schema.json`.
- Testes do planejador: `factory/tests/test_worker_dispatch_planner.py`.
- Limites do despacho offline: `factory/architecture/WORKER_DISPATCH_PLANNING.md`.
- Registro de identidade e transições de confiança (ledger offline): `factory/orchestration/worker-registry.schema.json` e `factory/scripts/validate_worker_registry.py`.
- Testes do registro: `factory/tests/test_worker_registry.py`.
- Verificação offline de prova de posse Ed25519: `factory/scripts/verify_worker_identity_challenge.py`.
- Contrato de desafio: `factory/orchestration/worker-identity-challenge.schema.json`.
- Dependência criptográfica fixada: `factory/requirements-crypto.txt`.
- Limites do protocolo: `factory/architecture/ED25519_WORKER_IDENTITY_VERIFICATION.md`.
- Integração offline de identidade, registro, política de chaves e nonce de uso único: `factory/scripts/authorize_worker_for_task.py`.
- Schema de política de chaves e rotação/revogação: `factory/orchestration/worker-key-policy.schema.json`.
- Testes da autorização vinculada à tarefa: `factory/tests/test_worker_task_authorization.py`.
- Limites do gate de autorização: `factory/architecture/TRUSTED_WORKER_TASK_AUTHORIZATION.md`.
- Limites criptográficos e implantação futura: `factory/architecture/WORKER_IDENTITY_AND_REGISTRATION.md`.
- Projeto-exemplo: `factory/projects/unified-example.json`.
- Validador e testes: `factory/scripts/validate_unified_project.py` e `factory/tests/test_unified_project.py`.

Stacks são escolhidas por alvo e módulo: Kotlin Multiplatform, Flutter, padrões Web ou SDKs nativos podem coexistir sob contratos comuns. Relógios, smart bands e TVs não serão forçados a usar a mesma UI de celular.

- Política de engenharia autônoma, autocorreção limitada e validação independente: `factory/policies/autonomous-quality-loop.json` e `factory/architecture/AUTONOMOUS_ENGINEERING_AND_SELF_REPAIR.md`.
- Validador e testes da política de autonomia: `factory/scripts/validate_autonomous_policy.py` e `factory/tests/test_autonomous_policy.py`.
- Política de licenças, proveniência, versões imutáveis e SBOM: `factory/architecture/OPEN_SOURCE_LICENSE_AND_PROVENANCE_POLICY.md`.

- Diagnóstico conservador de falhas CI (sem execução ou edição automática): `factory/scripts/classify_test_failure.py`, contrato `factory/orchestration/test-evidence.schema.json` e testes `factory/tests/test_failure_classifier.py`.
- Política de direitos por versão e preservação de licença exata: `factory/architecture/VERSION_LICENSE_RIGHTS.md`.
- Limites e fluxo de diagnóstico/reparo: `factory/architecture/FAILURE_DIAGNOSIS_AND_REPAIR_CONTROLLER.md`.

- Planejador de autorreparo limitado, sem execução: `factory/scripts/plan_bounded_repair.py`, contratos `factory/orchestration/repair-plan-input.schema.json` e `factory/orchestration/repair-plan-output.schema.json`, testes `factory/tests/test_bounded_repair_planner.py`.
- Governança de tentativas e pré-condições para executor futuro: `factory/architecture/BOUNDED_REPAIR_PLANNING.md`.

- Ledger SQLite local para reserva atômica de até duas tentativas por falha: `factory/scripts/repair_attempt_ledger.py` e testes `factory/tests/test_repair_attempt_ledger.py`.
- Limitações de rollback, confiança local e implantação futura: `factory/architecture/REPAIR_ATTEMPT_LEDGER.md`.

- Cadeia de auditoria SHA-256 com checkpoint externo independente: `factory/scripts/verify_audit_anchor.py`, testes `factory/tests/test_audit_anchor.py` e limites `factory/architecture/EXTERNAL_AUDIT_ANCHOR.md`.

- Autorização RBAC fail-closed por função, ação e recurso: `factory/scripts/authorize_factory_action.py`, schema `factory/orchestration/authorization-policy.schema.json`, testes `factory/tests/test_factory_rbac.py` e limites `factory/architecture/ROLE_BASED_AUTHORIZATION.md`.

- Protocolo de mensagens do control plane, validador estrutural, testes e limites: `factory/orchestration/control-plane-message.schema.json`, `factory/scripts/validate_control_plane_message.py`, `factory/tests/test_control_plane_message.py`, `factory/architecture/WORKER_CONTROL_PLANE_PROTOCOL.md`.
- **Novo gate de mensagens worker autenticadas Ed25519 com nonce atômico anti-replay:** `factory/scripts/authenticate_control_plane_message.py`, schema de chaves públicas confiáveis `factory/orchestration/trusted-worker-public-keys.schema.json`, testes `factory/tests/test_control_plane_authentication.py` e limites `factory/architecture/AUTHENTICATED_CONTROL_PLANE_MESSAGES.md`. Verifica assinatura sobre JSON canônico sem `auth.signature`, vincula fingerprint ao registro/política e consome nonce + message_id em transação SQLite.
- **Novo gerenciador transacional local de leases:** `factory/scripts/task_lease_manager.py`, contratos `factory/orchestration/task-lease-request.schema.json` e `factory/orchestration/task-lease-output.schema.json`, testes `factory/tests/test_task_lease_manager.py` e limites `factory/architecture/TRANSACTIONAL_TASK_LEASES.md`. Reserva tarefas e recursos exclusivos com idempotência, expiração, renovação e fencing tokens; não contata workers nem executa tarefas.

## Objetivo operacional

Receber uma ideia ou issue e produzir, em workspace isolado:
1. especificação, critérios de aceitação e matriz de dispositivos/sistemas;
2. arquitetura e seleção de stack compatível com o alvo;
3. projeto/código em branch descartável;
4. testes unitários, estáticos e de integração;
5. build e pacote próprio da plataforma;
6. testes em emulador, simulador ou dispositivo físico compatível;
7. revisão independente de código, segurança, privacidade e licenças;
8. relatório com evidências, hashes e Draft PR.

Cada aplicativo declara plataforma principal, versões explicitamente suportadas, arquiteturas de CPU, SDKs, formatos de pacote e dispositivos reais necessários. Não presumir que APK Android funciona em smartwatch, smart band ou TV.

## Estrutura

- `factory/catalog/`: ferramentas, fontes oficiais e catálogo de versões/SDKs por sistema.
- `factory/scripts/monitor_official_os_sources.py`: monitor de disponibilidade e hashes das fontes oficiais.
- `factory/scripts/validate_os_catalog.py`: validação offline do catálogo de versões.
- `factory/catalog/OS_VERSION_CATALOG.md`: instruções de atualização, revisão e execução.
- `factory/platforms/`: matriz de plataformas e política de cobertura por versão.
- `factory/pipelines/`: pipelines específicos por alvo.
- `factory/scripts/factory_task_queue.py`: fila tipada; não executa código.
- `factory/scripts/factory_controller.py`: manifestos, estados e evidências.
- `factory/policies/`: escopo, sandbox, permissões e aprovação.
- `factory/projects/`: manifesto por aplicativo.
- `factory/memory/`: padrões de falha e soluções verificadas, sem segredos.
- `factory/reports/`: esquemas e relatórios; artefatos grandes devem ir para armazenamento apropriado.

## Pipeline comum

`IDEA → SPEC → PLATFORM_DISCOVERY → VERSION_DISCOVERY → PLAN → GENERATE → STATIC_CHECKS → UNIT_TESTS → BUILD → DEVICE_TESTS → UI/UX_TESTS → SECURITY → LICENSES/SBOM → INDEPENDENT_REVIEW → DRAFT_PR`

## Regras de arquitetura e isolamento

- Cada produto tem uma especificação e identidade próprias. Dentro dele, cada alvo tem checkout/workspace de build, SDK/toolchain, cache, pacote, assinatura e artefatos próprios, todos ligados à mesma revisão da especificação e dos contratos.
- Compartilhar lógica de negócio somente em módulos neutros revisados; UI, ciclo de vida, permissões e APIs de dispositivo permanecem específicos.
- Não compartilhar IDs de aplicativo, chaves de assinatura, credenciais, bancos ou dados de usuários entre produtos.
- Agentes recebem somente o workspace temporário e permissões mínimas.
- Executor sem Docker socket, HOME, SSH, keystores, tokens de produção ou secrets de publicação.
- Um validador separado revisa diffs e evidências; o autor do patch não aprova a própria segurança.
- Limites de tempo, tentativas, tamanho de patch, rede e custo são obrigatórios.
- Não executar agentes no telefone pessoal do usuário.

## Limites atuais

Esta é uma fundação de arquitetura e contratos, incluindo o primeiro manifesto unificado validável, não uma fábrica multiplataforma operacional. Os templates existentes são starters; não houve build/runtime real para todas as plataformas. O catálogo inicial e o monitor mensal de fontes oficiais já existem, mas a extração de versões continua sujeita a revisão humana; o monitor não faz scraping semântico nem altera o catálogo automaticamente. Ainda faltam cobertura histórica completa, templates específicos para macOS/iOS/watchOS/TVs adicionais, workers isolados, hosts/runners adequados, dispositivos de teste e armazenamento durável de evidências. A fila local agenda/reserva tarefas, mas não executa shell, Gradle, agentes, Docker, emuladores ou workflows.

Sem merge automático, publicação, assinatura de produção, submissão a lojas ou alteração de secrets/runners. PRs permanecem Draft para revisão humana.


## Execução de qualidade nativa no GitHub

- Workflow automatizado: `.github/workflows/lume-factory-autonomous-quality-cycle.yml`.
- Controlador de ciclo limitado: `factory/scripts/run_quality_cycle.py`.
- Testes do controlador: `factory/tests/test_run_quality_cycle.py`.
- Arquitetura, evidências, retenção e limites: `factory/architecture/GITHUB_NATIVE_AUTONOMOUS_QUALITY_CYCLE.md`.

O workflow roda em pushes/PRs de branches `factory/**` e por acionamento manual. Preserva logs, relatório JSON e manifesto SHA-256 em artefato de 90 dias, inclusive quando testes falham após o runner iniciar. Isso melhora a automação de validação, mas não instala workers autônomos nem substitui arquivamento permanente; indisponibilidade de runner continua BLOCKED sem evidência de execução.
