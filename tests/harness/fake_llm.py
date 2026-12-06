"""Deterministic offline LLM provider factory used by CLI/harness tests."""

from __future__ import annotations

from collections.abc import Mapping


class FakeLLMProvider:
    name = "test-fake-llm"

    def __init__(self) -> None:
        self.observations: list[Mapping[str, object]] = []

    def choose_strategy(self, observation: Mapping[str, object]) -> str | None:
        self.observations.append(dict(observation))
        return "suite_downgrade"


def build_provider() -> FakeLLMProvider:
    return FakeLLMProvider()
