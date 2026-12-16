import pytest
from lume_fabrica.agent_runtime import AgentRuntime, AgentSpec, RuntimeLimits
from lume_fabrica.collaboration import AgentCollaboration, CollaborationError, CollaborationLimits
from lume_fabrica.models import Task
from lume_fabrica.persistence import SQLiteTaskStore
from lume_fabrica.providers import MockProvider

def team():
    return [
        AgentSpec("researcher", "Pesquisador", "Identifique fatos e dúvidas."),
        AgentSpec("architect", "Arquiteto", "Proponha uma arquitetura."),
        AgentSpec("developer", "Desenvolvedor", "Descreva a implementação."),
        AgentSpec("qa", "QA", "Crie testes e critérios de aceite."),
        AgentSpec("reviewer", "Revisor", "Revise riscos e consistência."),
    ]

def test_five_agents_collaborate_in_order_and_persist_audit(tmp_path):
    store = SQLiteTaskStore(tmp_path / "collaboration.db")
    task = Task(title="Evoluir a fábrica", description="Criar um fluxo multiagente seguro")
    store.save_task(task)
    result = AgentCollaboration(AgentRuntime(MockProvider(), store=store)).run(task, team())
    assert result.completed is True
    assert [stage.agent_id for stage in result.stages] == [
        "researcher", "architect", "developer", "qa", "reviewer"
    ]
    assert result.total_tokens == sum(stage.total_tokens for stage in result.stages)
    events = [event["event_type"] for event in store.list_events(task.id)]
    assert events.count("collaboration_stage_succeeded") == 5
    assert events[-1] == "collaboration_succeeded"

def test_empty_team_is_rejected():
    with pytest.raises(CollaborationError, match="pelo menos um"):
        AgentCollaboration(AgentRuntime(MockProvider())).run(Task(title="x"), [])

def test_team_size_and_duplicate_ids_are_rejected():
    runner = AgentCollaboration(AgentRuntime(MockProvider()), limits=CollaborationLimits(max_agents=2))
    with pytest.raises(CollaborationError, match="Quantidade"):
        runner.run(Task(title="x"), team()[:3])
    duplicate = [team()[0], AgentSpec("researcher", "Outra função", "x")]
    with pytest.raises(CollaborationError, match="únicos"):
        runner.run(Task(title="x"), duplicate)

def test_disabled_agent_stops_pipeline_before_provider_execution():
    agents = [team()[0], AgentSpec("disabled", "QA", "testar", enabled=False)]
    result_events = []
    class AuditedStore:
        def record_event(self, task_id, event_type, details=None):
            result_events.append(event_type)
    runtime = AgentRuntime(MockProvider(), store=AuditedStore())
    with pytest.raises(CollaborationError, match="desabilitado"):
        AgentCollaboration(runtime).run(Task(title="x"), agents)
    assert "collaboration_stage_started" in result_events
    assert "collaboration_blocked" in result_events

def test_global_budget_blocks_before_starting_next_agent():
    runtime = AgentRuntime(MockProvider(), limits=RuntimeLimits(
        max_prompt_chars=12_000, max_output_tokens=64, max_total_tokens=256
    ))
    runner = AgentCollaboration(runtime, limits=CollaborationLimits(
        max_agents=5, max_total_tokens=100, max_context_chars=8_000
    ))
    with pytest.raises(CollaborationError, match="Orçamento global"):
        runner.run(Task(title="Tarefa curta", description="Contexto"), team()[:2])

def test_agent_failure_stops_pipeline():
    class FailsOnArchitect:
        name = "test"
        def generate(self, request):
            from lume_fabrica.providers import ProviderResponse
            if request.agent_id == "architect":
                raise OSError("failure")
            return ProviderResponse("ok", 2, 1, self.name)
    with pytest.raises(CollaborationError, match="etapa 2"):
        AgentCollaboration(AgentRuntime(FailsOnArchitect())).run(Task(title="x"), team()[:3])
