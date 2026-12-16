# Roteamento de agentes — Fase 3

## Objetivo

A Fase 3 adiciona seleção explícita de provedor por função do agente. O roteador trabalha somente com provedores registrados em memória e mantém o `MockProvider` como opção offline.

## Exemplo

```python
from lume_fabrica.agent_runtime import AgentSpec
from lume_fabrica.models import Task
from lume_fabrica.providers import MockProvider
from lume_fabrica.router import AgentRouter, ProviderRegistry

router = AgentRouter(
    ProviderRegistry([MockProvider()]),
    role_routes={"pesquisador": "mock", "qa": "mock"},
    fallback_provider="mock",
)
result = router.run(
    Task(title="Auditar módulo", description="Verificar riscos"),
    AgentSpec("qa", "QA", "Crie casos de teste."),
)
```

## Regras de segurança

- Não há descoberta automática de provedores, endpoints ou credenciais.
- Um provedor só pode ser escolhido se estiver no `ProviderRegistry`.
- Uma rota especializada configurada mas não registrada falha fechada.
- O fallback é explícito e usado somente quando não existe rota para a função.
- Falhas de um provedor especializado não provocam fallback silencioso.
- A trilha SQLite registra função, provedor e uso de fallback, nunca o prompt.
- O roteador delega limites e validação de resposta ao `AgentRuntime`.
- O roteador não executa texto retornado, ferramentas, shell, patches ou operações GitHub.

## Limitações atuais

O registro aceita implementações do contrato `Provider`, mas esta fase não inclui conectores de modelos reais, gestão de segredos, chamadas HTTP, timeouts de rede ou orçamento monetário. Nenhum serviço externo é ativado automaticamente.

## Próxima etapa

Adicionar contratos de capacidade e metadados de modelos (contexto, custo estimado, modalidades e disponibilidade), sem ativar rede. Depois disso, provedores reais poderão ser integrados isoladamente, com segredos fora do repositório, timeout/cancelamento e testes de falha.
