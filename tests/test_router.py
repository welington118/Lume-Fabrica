import pytest

from lume_fabrica.agent_runtime import AgentSpec, RuntimeLimits
from lume_fabrica.models import Task
from lume_fabrica.persistence import SQLiteTaskStore
from lume_fabrica.providers import MockProvider, ProviderResponse
from lume_fabrica.router import AgentRouter, ProviderRegistry, ProviderRegistryError, create_local_router


class NamedProvider:
    def __init__(self, name):
        self.name = name
        self.calls = 0

    def generate(self, request):
        self.calls += 1
        return ProviderResponse(
            text=f"resposta de {self.name}",
            input_tokens=max(1, (len(request.prompt) + 3) // 4),
            output_tokens=5,
            provider=self.name,
        )


def agent(role="Pesquisador"):
    return AgentSpec("researcher", role, "Analise a tarefa.")


def test_role_route_selects_registered_provider():
    specialist = NamedProvider("specialist")
    router = AgentRouter(
        ProviderRegistry([MockProvider(), specialist]),
        role_routes={"pesquisador": "specialist"},
    )
    result = router.run(Task(title="Pesquisar"), agent("PESQUISADOR"))
    assert result.provider == "specialist"
    assert specialist.calls == 1


def test_unmapped_role_uses_explicit_mock_fallback():
    router = create_local_router()
    decision = router.resolve(agent("Revisor"))
    assert decision.provider == "mock"
    assert decision.used_fallback is True


def test_explicit_route_to_unregistered_provider_fails_closed():
    router = AgentRouter(
        ProviderRegistry([MockProvider()]),
        role_routes={"qa": "remote-not-installed"},
    )
    with pytest.raises(ProviderRegistryError, match="não permitido"):
        router.run(Task(title="Testar"), agent("QA"))


def test_provider_failure_does_not_silently_fallback():
    failing = NamedProvider("specialist")
    def broken(_request):
        raise OSError("offline")
    failing.generate = broken
    fallback = MockProvider()
    router = AgentRouter(
        ProviderRegistry([fallback, failing]),
        role_routes={"pesquisador": "specialist"},
    )
    from lume_fabrica.agent_runtime import AgentRuntimeError
    with pytest.raises(AgentRuntimeError, match="provedor falhou"):
        router.run(Task(title="Pesquisar"), agent())
    assert fallback.name == "mock"


def test_route_is_audited_without_prompt_content(tmp_path):
    store = SQLiteTaskStore(tmp_path / "routes.db")
    task = Task(title="não registrar conteúdo confidencial", description="segredo")
    router = create_local_router(store=store)
    router.run(task, agent())
    events = store.list_events(task.id)
    route_event = next(event for event in events if event["event_type"] == "agent_route_selected")
    assert route_event["details"]["provider"] == "mock"
    assert "segredo" not in str(route_event)


def test_duplicate_provider_names_are_rejected():
    with pytest.raises(ProviderRegistryError, match="duplicado"):
        ProviderRegistry([MockProvider(), MockProvider()])


def test_empty_registry_is_rejected():
    with pytest.raises(ProviderRegistryError, match="pelo menos um"):
        ProviderRegistry([])


def test_invalid_runtime_limits_are_passed_to_runtime():
    router = AgentRouter(
        ProviderRegistry([MockProvider()]),
        runtime_limits=RuntimeLimits(max_prompt_chars=1, max_output_tokens=1, max_total_tokens=1),
    )
    from lume_fabrica.agent_runtime import AgentRuntimeError
    with pytest.raises(AgentRuntimeError, match="caracteres"):
        router.run(Task(title="prompt maior que um caractere"), agent())
