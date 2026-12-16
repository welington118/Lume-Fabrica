"""Roteamento explícito de agentes para provedores registrados.

O roteador não descobre endpoints, não lê segredos e não cria conexões de rede.
Somente provedores registrados pelo chamador podem receber tarefas.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping

from .agent_runtime import AgentResult, AgentRuntime, AgentRuntimeError, AgentSpec
from .models import Task
from .persistence import SQLiteTaskStore
from .providers import MockProvider, Provider


class ProviderRegistryError(ValueError):
    """Registro de provedores inválido ou incompleto."""


class ProviderRegistry:
    """Allowlist em memória de provedores previamente construídos."""

    def __init__(self, providers: tuple[Provider, ...] | list[Provider]) -> None:
        registered: dict[str, Provider] = {}
        for provider in providers:
            name = getattr(provider, "name", None)
            if not isinstance(name, str) or not name.strip():
                raise ProviderRegistryError("Todo provedor precisa ter um nome válido")
            key = name.strip().lower()
            if key in registered:
                raise ProviderRegistryError(f"Provedor duplicado: {key}")
            registered[key] = provider
        if not registered:
            raise ProviderRegistryError("Registre pelo menos um provedor")
        self._providers = registered

    def get(self, name: str) -> Provider:
        if not isinstance(name, str) or not name.strip():
            raise ProviderRegistryError("Nome de provedor inválido")
        try:
            return self._providers[name.strip().lower()]
        except KeyError as error:
            raise ProviderRegistryError(f"Provedor não permitido: {name}") from error

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(sorted(self._providers))


@dataclass(frozen=True, slots=True)
class RouteDecision:
    role: str
    provider: str
    used_fallback: bool


class AgentRouter:
    """Seleciona um provedor por função e delega validação ao AgentRuntime.

    As chaves de role_routes são funções normalizadas (case-insensitive).
    Uma rota explicitamente configurada nunca cai silenciosamente no fallback.
    """

    def __init__(
        self,
        registry: ProviderRegistry,
        *,
        role_routes: Mapping[str, str] | None = None,
        fallback_provider: str = "mock",
        store: SQLiteTaskStore | None = None,
        runtime_limits=None,
    ) -> None:
        self.registry = registry
        self.role_routes = {
            self._normalize(role): provider.strip().lower()
            for role, provider in (role_routes or {}).items()
        }
        if any(not role or not provider for role, provider in self.role_routes.items()):
            raise ProviderRegistryError("Funções e provedores das rotas são obrigatórios")
        self.fallback_provider = fallback_provider.strip().lower()
        self.registry.get(self.fallback_provider)
        self.store = store
        self.runtime_limits = runtime_limits

    @staticmethod
    def _normalize(value: str) -> str:
        if not isinstance(value, str):
            raise ProviderRegistryError("Função do agente deve ser texto")
        return " ".join(value.casefold().split())

    def resolve(self, agent: AgentSpec) -> RouteDecision:
        role = self._normalize(agent.role)
        configured = self.role_routes.get(role)
        if configured is not None:
            provider = self.registry.get(configured)
            return RouteDecision(role, provider.name, False)
        provider = self.registry.get(self.fallback_provider)
        return RouteDecision(role, provider.name, True)

    def run(self, task: Task, agent: AgentSpec) -> AgentResult:
        decision = self.resolve(agent)
        if self.store is not None:
            self.store.record_event(task.id, "agent_route_selected", {
                "agent_id": agent.agent_id,
                "role": decision.role,
                "provider": decision.provider,
                "used_fallback": decision.used_fallback,
            })
        provider = self.registry.get(decision.provider)
        runtime = AgentRuntime(
            provider,
            store=self.store,
            **({"limits": self.runtime_limits} if self.runtime_limits is not None else {}),
        )
        try:
            return runtime.run(task, agent)
        except AgentRuntimeError:
            # Falhas do provedor não são mascaradas por fallback automático.
            raise


def create_local_router(*, store: SQLiteTaskStore | None = None) -> AgentRouter:
    """Cria roteador offline pronto para testes, sem dependências externas."""
    return AgentRouter(ProviderRegistry([MockProvider()]), store=store)
