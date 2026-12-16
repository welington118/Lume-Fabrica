# Lume Fábrica

Fábrica modular para automatizar o ciclo de desenvolvimento de software, começando por projetos Android. O objetivo é evoluir com agentes especializados, testes, diagnóstico, compilação e rastreabilidade, mantendo controles de segurança.

> **Estado:** núcleo 0.2.0. Persistência SQLite e trilha de eventos estão disponíveis. Ainda não é uma fábrica autônoma completa; integrações externas e execução de agentes estão desabilitadas por padrão.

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
5. Agentes especializados com contratos de entrada/saída.
6. Integração Android/Gradle e relatórios de build.
7. Painel de controle.

Consulte [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
