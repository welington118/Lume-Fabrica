# Colaboração Multi-IA — primeira versão

A classe `AgentCollaboration` coordena etapas sequenciais com papéis separados:
pesquisador, arquiteto, desenvolvedor, QA e revisor. Cada agente recebe a tarefa
e os resultados textuais anteriores; cada etapa tem evento de auditoria e os
tokens são somados em um orçamento global.

## Segurança e limitações
- Usa o contrato Provider e o runtime existente; o MockProvider continua local e sem rede.
- Não executa ferramentas, shell, código, patches ou chamadas GitHub.
- Texto de etapas anteriores é dado não confiável, explicitamente rotulado no contexto.
- Falhas interrompem a pipeline; não há repetição automática nem loop infinito.
- IDs duplicados, equipe excessiva, agentes desativados, contexto excessivo e
  orçamento insuficiente são bloqueados.
- O limite global é conservador: antes de cada etapa reserva a estimativa de
  entrada e o máximo de saída configurado no runtime.
- Isto valida a orquestração sequencial, não comprova colaboração entre modelos
  reais nem qualidade semântica dos resultados.

## Exemplo
```python
from lume_fabrica.agent_runtime import AgentRuntime, AgentSpec
from lume_fabrica.collaboration import AgentCollaboration
from lume_fabrica.models import Task
from lume_fabrica.providers import MockProvider

team = [
    AgentSpec("researcher", "Pesquisador", "Identifique fatos e dúvidas."),
    AgentSpec("architect", "Arquiteto", "Proponha uma arquitetura."),
    AgentSpec("developer", "Desenvolvedor", "Descreva a implementação."),
    AgentSpec("qa", "QA", "Crie testes e critérios de aceite."),
    AgentSpec("reviewer", "Revisor", "Revise riscos e consistência."),
]
result = AgentCollaboration(AgentRuntime(MockProvider())).run(
    Task(title="Evoluir a fábrica", description="Criar um fluxo multiagente seguro"),
    team,
)
```

Próximos passos: validação estruturada de artefatos entre agentes, provedores
reais com timeout e orçamento monetário, e sandbox isolado para ferramentas.
