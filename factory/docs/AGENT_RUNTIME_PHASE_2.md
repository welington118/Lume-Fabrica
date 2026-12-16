# Fase 2 — Runtime inicial de agentes

## Entrega
- Contrato Provider independente de fornecedor.
- MockProvider determinístico, local e sem rede ou credenciais.
- AgentRuntime com validação de identidade, habilitação, tamanho do prompt,
  orçamento estimado/real de tokens e validação da resposta.
- Eventos de auditoria no SQLite, sem armazenar prompts ou respostas.
- Testes para execução local, bloqueios, resposta inválida e excesso de consumo.

## Limites de segurança
O runtime não executa código, shell, ferramentas, patches, chamadas GitHub ou
ações em projetos. O texto produzido pelo agente é dado não confiável e exige
revisão antes de qualquer uso. O MockProvider valida o fluxo, mas não comprova
conexão com um modelo real.

Ainda não há timeout duro para chamadas de provedores síncronos nem isolamento
de processo. Provedores reais devem permanecer desabilitados até a implementação
de timeout/cancelamento, gestão segura de segredos, allowlist de endpoints,
limites de custo por fornecedor e testes de integração isolados.

## Uso básico
```python
from lume_fabrica.agent_runtime import AgentRuntime, AgentSpec
from lume_fabrica.models import Task
from lume_fabrica.providers import MockProvider

runtime = AgentRuntime(MockProvider())
result = runtime.run(
    Task(title="Revisar arquitetura"),
    AgentSpec("architect", "Arquiteto", "Liste riscos e recomendações."),
)
print(result.text)
```

## Critérios pendentes
1. Provedor real configurado por segredo externo e endpoint permitido.
2. Timeout/cancelamento e controle de custo monetário por fornecedor.
3. Execução de múltiplos agentes com transferência estruturada e validação independente.
4. Sandbox real e política de ferramentas com permissões mínimas.
5. CI remoto verde; atualmente bloqueado pelo limite de uso do GitHub Actions.
