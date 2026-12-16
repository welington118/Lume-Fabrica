# Lume Fábrica

Fábrica modular para automatizar o ciclo de desenvolvimento de software, começando por projetos Android. O objetivo é evoluir com agentes especializados, testes, diagnóstico, compilação e rastreabilidade, mantendo controles de segurança.

> **Estado:** núcleo 0.2.0. Persistência SQLite, trilha de eventos e runtime local com provedor simulado estão disponíveis. Ainda não é uma fábrica autônoma completa; provedores externos, ferramentas e execução de ações em projetos permanecem desabilitados.

## Princípios
- Open source e modular.
- Segurança por padrão e permissões mínimas.
- Branches protegidas nunca recebem escrita automatizada.
- Pull Requests e evidências antes de qualquer integração.
- Limites de tentativas para impedir loops infinitos.
- Histórico persistente de tarefas e eventos verificáveis.

## Requisitos
- Python 3.11 ou superior.

## Instalação e execução
```bash
python -m pip install -e ".[dev]"
lume-fabrica status
python -m pytest -q
```

## Colaboração Multi-IA

A fábrica agora possui uma pipeline sequencial limitada para os papéis de
pesquisador, arquiteto, desenvolvedor, QA e revisor. Cada etapa recebe o
contexto textual anterior, tem seus tokens contabilizados e gera eventos de
auditoria. Falhas interrompem a execução; não há repetição automática nem
execução de ferramentas. Veja
[factory/docs/MULTI_AGENT_COLLABORATION.md](factory/docs/MULTI_AGENT_COLLABORATION.md).

## Runtime local de agentes

A Fase 2 adiciona contratos independentes de provedor e um runtime local:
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
O MockProvider não usa rede nem credenciais. O runtime valida limites de prompt e
tokens, registra eventos no SQLite e trata a resposta como texto não confiável.
Ele não executa código, shell, ferramentas, patches ou chamadas GitHub. Consulte
[factory/docs/AGENT_RUNTIME_PHASE_2.md](factory/docs/AGENT_RUNTIME_PHASE_2.md)
para limites e próximos critérios de segurança.

## Persistência SQLite
O orquestrador pode receber `SQLiteTaskStore` para restaurar tarefas após reinício e registrar eventos:
```python
from lume_fabrica.orchestrator import Orchestrator
from lume_fabrica.persistence import SQLiteTaskStore

store = SQLiteTaskStore("data/lume_fabrica.db")
factory = Orchestrator(store=store)
```
O banco é local. Não armazene tokens, senhas ou segredos nele. Faça backup antes de operações de manutenção.

## Estrutura
- `src/lume_fabrica/`: núcleo, orquestrador e persistência.
- `tests/`: testes automatizados.
- `docs/ARCHITECTURE.md`: arquitetura e roadmap.
- `.github/workflows/python-ci.yml`: CI para testes Python.

## Segurança
A escrita em branches requer autorização explícita. `main`, `master`, `production`, `prod` e branches PLAY são bloqueadas pela política inicial. Ações destrutivas também são bloqueadas sem autorização explícita.

## Roadmap
1. Núcleo, políticas e CI.
2. Persistência SQLite e auditoria local. (implementado)
3. Integração GitHub somente leitura.
4. Executor isolado com permissões mínimas.
5. Contratos e runtime local de agentes com provedor simulado. (implementado parcialmente)
6. Provedores reais, timeout, gestão segura de segredos e controle de custo.
7. Executor isolado com permissões mínimas.
8. Integração Android/Gradle e relatórios de build.
9. Painel de controle.

Consulte [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
