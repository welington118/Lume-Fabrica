from .models import Agent

AGENTS: tuple[Agent, ...] = (
    Agent("orchestrator", "Orquestrador central", "Planeja o ciclo, distribui tarefas e controla dependências.", ("planning", "scheduling", "reporting")),
    Agent("kotlin-java", "Programador Kotlin e Java", "Implementa e corrige código Kotlin/Java em branch isolada.", ("kotlin", "java", "refactoring")),
    Agent("android", "Especialista Android", "Cuida de SDK, Gradle, manifesto, permissões e compatibilidade.", ("android-sdk", "gradle", "compose")),
    Agent("architecture", "Arquitetura de software", "Analisa estrutura, módulos e decisões técnicas.", ("analysis", "modularization")),
    Agent("ui-ux", "UI/UX e Design System", "Define telas, componentes, temas e acessibilidade.", ("material3", "design-system")),
    Agent("typography-icons", "Tipografia, ícones e widgets", "Cuida de fontes, ícones, widgets e recursos visuais.", ("typography", "icons", "widgets")),
    Agent("tests", "Testes automatizados", "Cria e executa testes unitários e de integração.", ("junit", "espresso", "coverage")),
    Agent("diagnostics", "Diagnóstico e correção", "Lê logs, encontra causas e propõe correções verificáveis.", ("logs", "debugging")),
    Agent("security", "Segurança e auditoria", "Procura segredos, riscos e violações de política.", ("secret-scan", "static-analysis", "audit")),
    Agent("build-release", "Compilação e distribuição", "Compila APK Debug, calcula SHA-256 e prepara artefatos.", ("apk", "sha256", "fastlane")),
    Agent("documentation", "Documentação e relatórios", "Mantém README, arquitetura, evidências e relatórios.", ("docs", "reports")),
    Agent("research", "Pesquisa open source", "Avalia ferramentas gratuitas e compatíveis com Android/GitHub.", ("research", "evaluation")),
)

def _build_registry(agents):
    # Duplicado sobrescrevia em silencio no dict comprehension: o segundo
    # agente vencia e o primeiro sumia do registro sem erro (sonda
    # agentes 2026-12-31). Registro canonico invalido deve falhar alto.
    registry = {}
    for agent in agents:
        if agent.id in registry:
            raise ValueError(f"agent.id duplicado no registro: {agent.id!r}")
        registry[agent.id] = agent
    return registry


AGENTS_BY_ID = _build_registry(AGENTS)
