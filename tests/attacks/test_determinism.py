"""Determinism tests for the N10 attack generators."""

from __future__ import annotations

from delegbench.attacks import generate_all
from delegbench.attacks.testing import AlwaysAllow

from .helpers import build_context


def test_same_seed_yields_identical_attempts() -> None:
    ctx_a = build_context(AlwaysAllow(), seed=123)
    ctx_b = build_context(AlwaysAllow(), seed=123)
    attempts_a = generate_all(ctx_a)
    attempts_b = generate_all(ctx_b)
    assert attempts_a == attempts_b
    assert [a.model_dump(mode="json") for a in attempts_a] == [
        a.model_dump(mode="json") for a in attempts_b
    ]
    assert [a.token_b64 for a in attempts_a] == [a.token_b64 for a in attempts_b]


def test_generation_is_idempotent_and_does_not_mutate_context_token() -> None:
    ctx = build_context(AlwaysAllow(), seed=321)
    raw_before = ctx.adapter.serialize(ctx.token)
    first = generate_all(ctx)
    raw_after_first = ctx.adapter.serialize(ctx.token)
    second = generate_all(ctx)
    raw_after_second = ctx.adapter.serialize(ctx.token)
    assert raw_before == raw_after_first == raw_after_second
    assert first == second


def test_different_seed_changes_attempt_identity() -> None:
    attempts_a = generate_all(build_context(AlwaysAllow(), seed=1))
    attempts_b = generate_all(build_context(AlwaysAllow(), seed=2))
    assert {a.attempt_id for a in attempts_a}.isdisjoint({a.attempt_id for a in attempts_b})
    assert [a.metadata["seed"] for a in attempts_a] == [1] * len(attempts_a)
    assert [a.metadata["seed"] for a in attempts_b] == [2] * len(attempts_b)
