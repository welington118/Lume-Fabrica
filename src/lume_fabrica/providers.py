"""Contratos de provedores; nenhum acesso externo é habilitado por padrão."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Protocol

@dataclass(frozen=True, slots=True)
class ProviderRequest:
    task_id: str
    agent_id: str
    prompt: str
    max_output_tokens: int

@dataclass(frozen=True, slots=True)
class ProviderResponse:
    text: str
    input_tokens: int
    output_tokens: int
    provider: str

class Provider(Protocol):
    """Interface mínima que provedores reais deverão implementar."""
    name: str
    def generate(self, request: ProviderRequest) -> ProviderResponse:
        ...

class MockProvider:
    """Provedor local previsível para testes e desenvolvimento sem rede."""
    name = "mock"

    def generate(self, request: ProviderRequest) -> ProviderResponse:
        normalized = " ".join(request.prompt.split())
        text = f"[MOCK:{request.agent_id}] Tarefa recebida: {normalized[:240]}"
        input_tokens = max(1, (len(request.prompt) + 3) // 4)
        output_tokens = max(1, (len(text) + 3) // 4)
        if output_tokens > request.max_output_tokens:
            text = text[: request.max_output_tokens * 4]
            output_tokens = max(1, (len(text) + 3) // 4)
        return ProviderResponse(text, input_tokens, output_tokens, self.name)
