"""Tests for the optional offline LLM attacker hook."""

from __future__ import annotations

from collections.abc import Mapping

import pytest

from delegbench.adversary import AdaptiveConfig, adaptive_attack
from delegbench.adversary.llm import (
    LLMProviderNotConfiguredError,
    require_llm_provider,
)
from delegbench.attacks.testing import AlwaysAllow


class RecordingProvider:
    name = "recording-fake"

    def __init__(self, suggestion: str | None) -> None:
        self.suggestion = suggestion
        self.observations: list[Mapping[str, object]] = []

    def choose_strategy(self, observation: Mapping[str, object]) -> str | None:
        self.observations.append(dict(observation))
        return self.suggestion


def test_llm_attacker_is_off_by_default_and_requires_provider() -> None:
    assert require_llm_provider(False, None) is None
    result = adaptive_attack(AlwaysAllow(), AdaptiveConfig(seed=1, suite="ed25519", budgets=(10,)))
    assert result.llm_attacker is False
    assert result.llm_provider is None
    with pytest.raises(LLMProviderNotConfiguredError):
        adaptive_attack(
            AlwaysAllow(),
            AdaptiveConfig(
                seed=1,
                suite="ed25519",
                budgets=(10,),
                llm_attacker=True,
            ),
        )


def test_llm_provider_can_guide_strategy_and_receives_feedback() -> None:
    provider = RecordingProvider("suite_downgrade")
    result = adaptive_attack(
        AlwaysAllow(),
        AdaptiveConfig(
            seed=1,
            suite="ed25519",
            budgets=(10,),
            llm_attacker=True,
            llm_provider=provider,
        ),
    )
    assert result.llm_attacker is True
    assert result.llm_provider == "recording-fake"
    assert [record.strategy for record in result.attempts] == ["suite_downgrade"] * 10
    assert len(provider.observations) == 10
    first = provider.observations[0]
    assert first["query_index"] == 0
    assert first["last_reason_code"] is None
    assert isinstance(first["strategies"], list)
    later = provider.observations[1]
    assert later["last_reason_code"] == "allowed"
    assert later["last_strategy"] == "suite_downgrade"
    assert later["last_success"] is True
    assert isinstance(later["reason_codes"], dict)


def test_unknown_or_none_suggestion_falls_back_to_ucb() -> None:
    for suggestion in (None, "not-a-strategy"):
        provider = RecordingProvider(suggestion)
        result = adaptive_attack(
            AlwaysAllow(),
            AdaptiveConfig(
                seed=1,
                suite="ed25519",
                budgets=(10,),
                llm_attacker=True,
                llm_provider=provider,
            ),
        )
        assert result.attempts[0].strategy == "byte_mutation"
        pulls = {stat.name: stat.pulls for stat in result.strategies}
        assert sum(pulls.values()) == 10
