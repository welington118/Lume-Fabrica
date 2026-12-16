"""Runtime local de agentes com limites, validação e trilha de auditoria.

Não executa shell, ferramentas, patches, rede ou código retornado pelo provedor.
A resposta é apenas dado textual para revisão posterior.
"""
from __future__ import annotations
from dataclasses import dataclass
from .models import Task
from .persistence import SQLiteTaskStore
from .providers import Provider, ProviderRequest, ProviderResponse

@dataclass(frozen=True, slots=True)
class AgentSpec:
    agent_id: str
    role: str
    instructions: str
    enabled: bool = True

@dataclass(frozen=True, slots=True)
class RuntimeLimits:
    max_prompt_chars: int = 12_000
    max_output_tokens: int = 1_024
    max_total_tokens: int = 4_096

    def __post_init__(self) -> None:
        if min(self.max_prompt_chars, self.max_output_tokens, self.max_total_tokens) < 1:
            raise ValueError("Todos os limites devem ser positivos")
        if self.max_output_tokens > self.max_total_tokens:
            raise ValueError("max_output_tokens não pode exceder max_total_tokens")

@dataclass(frozen=True, slots=True)
class AgentResult:
    task_id: str
    agent_id: str
    provider: str
    text: str
    input_tokens: int
    output_tokens: int
    total_tokens: int

class AgentRuntimeError(RuntimeError):
    """Falha segura do runtime; detalhes internos não incluem prompts."""

class AgentRuntime:
    def __init__(self, provider: Provider, *, limits: RuntimeLimits | None = None,
                 store: SQLiteTaskStore | None = None) -> None:
        self.provider = provider
        self.limits = limits or RuntimeLimits()
        self.store = store

    def run(self, task: Task, agent: AgentSpec) -> AgentResult:
        if not agent.enabled:
            self._audit(task.id, "agent_blocked", {"reason": "agent_disabled", "agent_id": agent.agent_id})
            raise AgentRuntimeError("Agente desabilitado")
        if not all(isinstance(value, str) for value in (
            agent.agent_id, agent.role, agent.instructions, task.title, task.description
        )):
            raise AgentRuntimeError("Campos do agente e da tarefa devem ser texto")
        if not agent.agent_id.strip() or not agent.role.strip():
            raise AgentRuntimeError("Identidade e função do agente são obrigatórias")
        prompt = (f"Função: {agent.role.strip()}\n"
                  f"Instruções: {agent.instructions.strip()}\n"
                  f"Tarefa: {task.title.strip()}\n"
                  f"Descrição: {task.description.strip()}")
        if len(prompt) > self.limits.max_prompt_chars:
            self._audit(task.id, "agent_blocked", {"reason": "prompt_limit", "agent_id": agent.agent_id})
            raise AgentRuntimeError("Prompt excede o limite de caracteres")
        estimated_input = max(1, (len(prompt) + 3) // 4)
        if estimated_input + self.limits.max_output_tokens > self.limits.max_total_tokens:
            self._audit(task.id, "agent_blocked", {"reason": "token_budget", "agent_id": agent.agent_id})
            raise AgentRuntimeError("Orçamento total de tokens insuficiente")
        request = ProviderRequest(task.id, agent.agent_id, prompt, self.limits.max_output_tokens)
        self._audit(task.id, "agent_started", {
            "agent_id": agent.agent_id, "provider": self.provider.name,
            "estimated_input_tokens": estimated_input,
        })
        try:
            response = self.provider.generate(request)
            self._validate_response(response, estimated_input)
        except Exception as error:
            self._audit(task.id, "agent_failed", {
                "agent_id": agent.agent_id, "error_type": type(error).__name__,
            })
            if isinstance(error, AgentRuntimeError):
                raise
            raise AgentRuntimeError("O provedor falhou; nenhuma ação externa foi executada") from error
        result = AgentResult(
            task_id=task.id, agent_id=agent.agent_id, provider=response.provider,
            text=response.text, input_tokens=response.input_tokens,
            output_tokens=response.output_tokens,
            total_tokens=response.input_tokens + response.output_tokens,
        )
        self._audit(task.id, "agent_succeeded", {
            "agent_id": agent.agent_id, "provider": response.provider,
            "input_tokens": response.input_tokens, "output_tokens": response.output_tokens,
            "total_tokens": result.total_tokens,
        })
        return result

    def _validate_response(self, response: ProviderResponse, estimated_input: int) -> None:
        if not isinstance(response, ProviderResponse):
            raise AgentRuntimeError("Resposta do provedor possui formato inválido")
        if not isinstance(response.text, str) or not response.text.strip():
            raise AgentRuntimeError("Resposta vazia ou inválida")
        if len(response.text) > self.limits.max_output_tokens * 4:
            raise AgentRuntimeError("Texto retornado excede o limite máximo de saída")
        if not isinstance(response.provider, str) or not response.provider.strip():
            raise AgentRuntimeError("Identificação do provedor ausente")
        if (not isinstance(response.input_tokens, int) or isinstance(response.input_tokens, bool)
                or not isinstance(response.output_tokens, int) or isinstance(response.output_tokens, bool)
                or response.input_tokens < 0 or response.output_tokens < 0):
            raise AgentRuntimeError("Contagem de tokens inválida")
        if response.input_tokens > self.limits.max_total_tokens:
            raise AgentRuntimeError("Consumo de entrada excede o orçamento")
        if response.output_tokens > self.limits.max_output_tokens:
            raise AgentRuntimeError("Provedor excedeu max_output_tokens")
        if response.input_tokens + response.output_tokens > self.limits.max_total_tokens:
            raise AgentRuntimeError("Provedor excedeu o orçamento total")
        if response.input_tokens == 0 and estimated_input > 0:
            raise AgentRuntimeError("Provedor reportou consumo de entrada inválido")

    def _audit(self, task_id: str, event: str, details: dict) -> None:
        if self.store is not None:
            self.store.record_event(task_id, event, details)
