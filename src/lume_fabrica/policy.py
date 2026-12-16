"""Políticas preventivas: a fábrica começa em modo seguro e sem escrita automática."""
from dataclasses import dataclass


PROTECTED_BRANCHES = {"main", "master", "production", "prod"}
PLAY_BRANCH_PREFIXES = ("play/", "release/play", "play-")


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    allowed: bool
    reason: str


def check_branch_write(branch: str, *, explicitly_authorized: bool = False) -> PolicyDecision:
    normalized = branch.strip().lower()
    if not normalized:
        return PolicyDecision(False, "Branch não informada.")
    if normalized in PROTECTED_BRANCHES:
        return PolicyDecision(False, f"Branch protegida: {branch}.")
    if any(normalized.startswith(prefix) for prefix in PLAY_BRANCH_PREFIXES):
        return PolicyDecision(False, f"Branch PLAY protegida: {branch}.")
    if not explicitly_authorized:
        return PolicyDecision(False, "Escrita exige autorização explícita.")
    return PolicyDecision(True, "Branch não protegida e operação autorizada.")


def check_destructive_action(*, explicitly_authorized: bool = False) -> PolicyDecision:
    if not explicitly_authorized:
        return PolicyDecision(False, "Ação destrutiva bloqueada sem autorização explícita.")
    return PolicyDecision(True, "Ação destrutiva autorizada; ainda requer revisão operacional.")
