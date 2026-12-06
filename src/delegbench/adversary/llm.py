"""Optional LLM attacker hook.

Default adaptive runs are fully offline and never touch the network. The LLM
path is opt-in behind ``AdaptiveConfig.llm_attacker`` (and the future
``--llm-attacker`` CLI flag owned by N13). No network client is bundled: an
explicit ``LLMProvider`` must be injected, otherwise enabling the flag raises
:class:`LLMProviderNotConfiguredError`.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Protocol, runtime_checkable

__all__ = [
    "LLMObservation",
    "LLMProvider",
    "LLMProviderNotConfiguredError",
    "require_llm_provider",
]

type LLMObservation = Mapping[str, object]


class LLMProviderNotConfiguredError(RuntimeError):
    """Raised when the LLM attacker is enabled without an injected provider."""


@runtime_checkable
class LLMProvider(Protocol):
    """Minimal injected provider interface for optional LLM-guided selection.

    Implementations perform their own offline or external reasoning; the
    adversary itself never opens sockets or reads credentials. Returning
    ``None`` or an unknown strategy name falls back to the UCB bandit.
    """

    name: str

    def choose_strategy(self, observation: LLMObservation) -> str | None:
        """Optionally suggest one registered strategy name for the next query."""


def require_llm_provider(
    enabled: bool,
    provider: LLMProvider | None,
) -> LLMProvider | None:
    """Validate provider configuration and return the provider when enabled."""

    if not enabled:
        return None
    if provider is None:
        raise LLMProviderNotConfiguredError(
            "llm_attacker=True requires an explicit LLMProvider; no built-in "
            "network provider is configured and default runs must stay offline. "
            "Pass llm_provider=... or disable llm_attacker."
        )
    return provider
