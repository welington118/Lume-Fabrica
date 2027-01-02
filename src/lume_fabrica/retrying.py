"""Retry limitado com backoff+jitter p/ erro transitorio do chamador.

Sonda retry-backoff 2026-12-31: StoreBusyError (trava alem do
busy_timeout, operacao nao commitada) nao tinha retry em nenhum
chamador: no claim/recover/complete/fail propagava e deixava a tarefa
'running' ate o recover; dentro de _execute virava falha da tarefa,
consumindo tentativa (terminal com max_attempts=1).

Regras (fail-closed):
- So repete callable declarado explicitamente idempotente
  (idempotent=True). Sem a declaracao, chama uma vez e propaga:
  repetir efeito nao idempotente duplicaria o efeito.
- So repete excecoes em `retryable` (padrao: StoreBusyError, cujo
  contrato e "nao commitado por esta chamada"). Qualquer outra
  (ValueError, TaskOwnershipLostError, erro real) propaga na hora.
- Orcamento duplo e finito: max_attempts E max_total_seconds
  (relogio injetavel); esgotado, RetryBudgetExhaustedError tipado
  encadeando o ultimo erro -- nunca retry infinito nem quente.
- Backoff exponencial com teto e jitter em [50%, 100%] do degrau
  (rng injetavel, saida fora de [0,1] e limitada): workers que
  colidiram nao acordam todos no mesmo instante.
- Cancelamento cooperativo (is_cancelled injetavel) conferido antes
  de cada tentativa, inclusive a primeira: cancelado nao executa
  efeito nem dorme de novo; RetryCancelledError tipado.
- Fencing e do chamador: repetir complete/fail com o mesmo
  expected_attempts faz o Store recusar se a posse mudou durante o
  backoff (TaskOwnershipLostError nao e retryable).
"""
from __future__ import annotations

import random
import time
from dataclasses import dataclass
from typing import Callable, TypeVar

from .store import StoreBusyError

T = TypeVar("T")


class RetryBudgetExhaustedError(RuntimeError):
    """Orcamento de retry esgotado; `last_error` e o erro transitorio."""

    def __init__(self, attempts: int, last_error: BaseException):
        super().__init__(
            f"retry esgotado apos {attempts} tentativa(s): "
            f"{type(last_error).__name__}: {last_error}")
        self.attempts = attempts
        self.last_error = last_error


class RetryCancelledError(RuntimeError):
    """Cancelamento cooperativo pedido antes/durante o backoff."""


def _number(value, name: str, low: float, high: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) \
            or not low <= float(value) <= high:
        raise ValueError(f"{name} deve ser numero entre {low} e {high}")
    return float(value)


@dataclass(frozen=True)
class RetryPolicy:
    """Orcamento de retry. Padrao curto: busy ja esperou o
    busy_timeout do Store (10 s); aqui so absorve a cauda da trava."""

    max_attempts: int = 4
    base_delay_seconds: float = 0.25
    max_delay_seconds: float = 4.0
    max_total_seconds: float = 15.0

    def __post_init__(self):
        if isinstance(self.max_attempts, bool) \
                or not isinstance(self.max_attempts, int) \
                or not 1 <= self.max_attempts <= 10:
            raise ValueError("max_attempts deve ser inteiro entre 1 e 10")
        _number(self.base_delay_seconds, "base_delay_seconds", 0, 60)
        _number(self.max_delay_seconds, "max_delay_seconds", 0, 300)
        _number(self.max_total_seconds, "max_total_seconds", 0, 3600)
        if self.max_delay_seconds < self.base_delay_seconds:
            raise ValueError(
                "max_delay_seconds nao pode ser menor que base_delay_seconds")

    def delay_for(self, retry_index: int, rng: Callable[[], float]) -> float:
        """Espera antes da tentativa retry_index+2 (retry_index>=0).

        Degrau = min(teto, base * 2**retry_index); jitter devolve
        entre 50% e 100% do degrau, sempre dentro do teto."""
        step = min(self.max_delay_seconds,
                   self.base_delay_seconds * (2 ** retry_index))
        fraction = rng()
        if isinstance(fraction, bool) \
                or not isinstance(fraction, (int, float)):
            raise ValueError("rng deve devolver numero entre 0 e 1")
        fraction = min(1.0, max(0.0, float(fraction)))
        return step * (0.5 + 0.5 * fraction)


def call_with_retry(
        fn: Callable[[], T], *, idempotent: bool = False,
        policy: RetryPolicy | None = None,
        retryable: tuple[type[BaseException], ...] = (StoreBusyError,),
        sleep: Callable[[float], None] = time.sleep,
        rng: Callable[[], float] = random.random,
        clock: Callable[[], float] = time.monotonic,
        is_cancelled: Callable[[], bool] | None = None) -> T:
    """Chama fn com retry limitado; ver regras no docstring do modulo."""
    if not callable(fn):
        raise ValueError("fn deve ser chamavel")
    policy = policy if policy is not None else RetryPolicy()
    if not isinstance(policy, RetryPolicy):
        raise ValueError("policy deve ser RetryPolicy")
    if is_cancelled is not None and is_cancelled():
        raise RetryCancelledError("cancelado antes da primeira tentativa")
    if not idempotent:
        return fn()  # sem declaracao de idempotencia: nunca repetir
    started = clock()
    attempts = 0
    while True:
        if attempts and is_cancelled is not None and is_cancelled():
            raise RetryCancelledError(
                f"cancelado apos {attempts} tentativa(s)")
        attempts += 1
        try:
            return fn()
        except retryable as exc:
            if attempts >= policy.max_attempts:
                raise RetryBudgetExhaustedError(attempts, exc) from exc
            delay = policy.delay_for(attempts - 1, rng)
            if clock() - started + delay > policy.max_total_seconds:
                raise RetryBudgetExhaustedError(attempts, exc) from exc
            sleep(delay)
