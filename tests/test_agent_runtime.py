import pytest
from lume_fabrica.agent_runtime import AgentRuntime, AgentRuntimeError, AgentSpec, RuntimeLimits
from lume_fabrica.models import Task
from lume_fabrica.persistence import SQLiteTaskStore
from lume_fabrica.providers import MockProvider, ProviderResponse

def make_agent(**kwargs):
    values = {"agent_id": "researcher", "role": "Pesquisador", "instructions": "Analise com cautela"}
    values.update(kwargs)
    return AgentSpec(**values)

def test_mock_provider_executes_without_network_and_persists_audit(tmp_path):
    store = SQLiteTaskStore(tmp_path / "runtime.db")
    task = Task(title="Auditar arquitetura", description="Identificar riscos")
    store.save_task(task)
    result = AgentRuntime(MockProvider(), store=store).run(task, make_agent())
    assert result.provider == "mock"
    assert result.agent_id == "researcher"
    assert "[MOCK:researcher]" in result.text
    assert result.total_tokens == result.input_tokens + result.output_tokens
    assert [e["event_type"] for e in store.list_events(task.id)] == ["agent_started", "agent_succeeded"]

def test_disabled_agent_is_blocked():
    with pytest.raises(AgentRuntimeError, match="desabilitado"):
        AgentRuntime(MockProvider()).run(Task(title="x"), make_agent(enabled=False))

def test_prompt_limit_is_enforced():
    runtime = AgentRuntime(MockProvider(), limits=RuntimeLimits(max_prompt_chars=20, max_output_tokens=10, max_total_tokens=30))
    with pytest.raises(AgentRuntimeError, match="caracteres"):
        runtime.run(Task(title="Uma tarefa muito longa"), make_agent())

def test_provider_cannot_exceed_output_token_limit():
    class OversizedProvider:
        name = "oversized"
        def generate(self, request):
            return ProviderResponse("resposta", 1, request.max_output_tokens + 1, self.name)
    with pytest.raises(AgentRuntimeError, match="max_output_tokens"):
        AgentRuntime(OversizedProvider()).run(Task(title="x"), make_agent())

def test_invalid_provider_response_is_rejected():
    class InvalidProvider:
        name = "invalid"
        def generate(self, request):
            return {"text": "não é o contrato"}
    with pytest.raises(AgentRuntimeError, match="formato inválido"):
        AgentRuntime(InvalidProvider()).run(Task(title="x"), make_agent())

def test_provider_exception_is_audited_without_prompt(tmp_path):
    class BrokenProvider:
        name = "broken"
        def generate(self, request):
            raise OSError("network unavailable")
    store = SQLiteTaskStore(tmp_path / "runtime.db")
    task = Task(title="segredo não deve ir ao log")
    with pytest.raises(AgentRuntimeError, match="provedor falhou"):
        AgentRuntime(BrokenProvider(), store=store).run(task, make_agent())
    events = store.list_events(task.id)
    assert events[-1]["event_type"] == "agent_failed"
    assert events[-1]["details"]["error_type"] == "OSError"
    assert "segredo" not in str(events)

def test_provider_cannot_return_oversized_text_with_fake_low_usage():
    class OversizedTextProvider:
        name = "oversized-text"
        def generate(self, request):
            return ProviderResponse("x" * (request.max_output_tokens * 4 + 1), 1, 1, self.name)
    with pytest.raises(AgentRuntimeError, match="Texto retornado excede"):
        AgentRuntime(OversizedTextProvider()).run(Task(title="x"), make_agent())
