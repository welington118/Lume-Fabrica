# Lume Fábrica

Fábrica modular para automatizar o ciclo de desenvolvimento de software, começando por projetos Android. O objetivo é evoluir com agentes especializados, testes, diagnóstico, compilação e rastreabilidade, mantendo controles de segurança.

> **Estado:** núcleo inicial (0.1.0). Ainda não é uma fábrica autônoma completa. Integrações externas e execução de agentes estão desabilitadas por padrão.

## Princípios
- Open source e modular.
- Segurança por padrão e permissões mínimas.
- Branches protegidas nunca recebem escrita automatizada.
- Pull Requests e evidências antes de qualquer integração.
- Limites de tentativas para impedir loops infinitos.
- Logs e resultados verificáveis.

## Requisitos
- Python 3.11 ou superior.

## Instalação e execução
```bash
python -m pip install -e ".[dev]"
lume-fabrica status
python -m pytest -q
```

## Estrutura
- `src/lume_fabrica/`: núcleo e orquestrador inicial.
- `tests/`: testes automatizados.
- `docs/ARCHITECTURE.md`: arquitetura e roadmap.
- `.github/workflows/python-ci.yml`: CI para testes Python.

## Segurança
A escrita em branches requer autorização explícita. `main`, `master`, `production`, `prod` e branches PLAY são bloqueadas pela política inicial. Ações destrutivas também são bloqueadas sem autorização explícita.

## Roadmap
1. Núcleo, políticas e CI.
2. Persistência SQLite e logs estruturados.
3. Integração GitHub read-only.
4. Executor isolado.
5. Agentes especializados.
6. Integração Android/Gradle e relatórios de build.
7. Painel de controle.

Consulte [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
