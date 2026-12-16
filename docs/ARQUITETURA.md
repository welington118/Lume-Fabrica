# Arquitetura da Lume Fábrica

## Princípios

1. **Segurança antes de autonomia.** Autonomia cresce por fases; ações
   irreversíveis e branches protegidas exigem aprovação.
2. **Evidência antes de conclusão.** Toda tarefa registra resultado ou erro.
3. **Idempotência.** Repetir a criação de um ciclo não duplica tarefas.
4. **Recuperação.** Tarefas interrompidas voltam à fila; concluídas não repetem.
5. **Isolamento por projeto.** Cada projeto tem repositório, branch autorizada,
   comandos, dependências e histórico próprios.
6. **Sem dependências desnecessárias.** A Fase 1 usa somente a biblioteca
   padrão do Python e SQLite.

## Componentes

| Componente | Responsabilidade |
|---|---|
| Orquestrador | Cria o ciclo, distribui tarefas e executa a fila respeitando dependências. |
| Agentes | Especialistas com responsabilidades separadas (ver `agents.py`). |
| Store (SQLite) | Projetos, agentes, tarefas, dependências, eventos, aprovações e relatórios. |
| Segurança | Branches protegidas, comandos destrutivos, varredura de segredos e SHA-256. |
| Painel | HTML gerado do estado real: projetos, agentes, tarefas, aprovações, relatórios e eventos. |
| CI | GitHub Actions executa compilação das fontes, testes e auditoria de segredos. |
| Modelo Android | Workflow reutilizável para testes, lint, APK Debug, SHA-256 e artefatos. |

## Fluxo de uma tarefa

```text
pending ──(dependências concluídas)──> running ──> done
   ^                                      │
   └──── falha com tentativas restantes ──┤
                                          └──> failed (limite atingido)
waiting_approval <── ação protegida ──────┘
```

## Integração com projetos

`config/projects.example.json` mostra o cadastro de Lume Launcher e ToqueTexto.
O cadastro não concede permissão de escrita: implementação futura deve ocorrer
em branch isolada `lume-fabrica/<projeto>`, com testes, evidências e Pull
Request. O nome real do repositório do ToqueTexto e sua branch autorizada devem
ser confirmados antes de qualquer integração.
