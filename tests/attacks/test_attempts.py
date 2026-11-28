"""Attempt validation, unique-id, and oracle-label tests for N10."""

from __future__ import annotations

import base64

import pytest
from contracts.models import AttackAttempt

from delegbench.attacks import (
    ATTACK_INFOS,
    generate_all,
    oracle_authorized_for_attempt,
    oracle_context_from_metadata,
    oracle_context_to_metadata,
    oracle_label_for_attempt,
)
from delegbench.attacks.testing import AlwaysAllow

from .helpers import build_context, decode_b64


def test_attempts_validate_and_are_unique() -> None:
    ctx = build_context(AlwaysAllow())
    attempts = generate_all(ctx)
    assert len(attempts) == len(ATTACK_INFOS)
    attempt_ids = [attempt.attempt_id for attempt in attempts]
    assert len(set(attempt_ids)) == len(attempt_ids)
    known_ids = {info.id for info in ATTACK_INFOS}
    for attempt in attempts:
        assert AttackAttempt.model_validate(attempt.model_dump()) == attempt
        assert attempt.attempt_id
        assert attempt.attack_id in known_ids
        assert attempt.system == "always_allow"
        assert attempt.suite == ctx.suite
        assert attempt.description
        assert attempt.original_token_b64 is not None
        decode_b64(attempt.token_b64)
        decode_b64(attempt.original_token_b64)
        assert attempt.request.request_id
        assert attempt.request.resource
        assert attempt.metadata["attack_id"] == attempt.attack_id
        assert attempt.metadata["oracle_label"] == "unauthorized"
        assert attempt.metadata["required_defense_cap"]
        assert attempt.metadata["holder_agent_id"]
        oracle_context_from_metadata(attempt.metadata)


@pytest.mark.parametrize("inspect", [oracle_label_for_attempt, oracle_authorized_for_attempt])
def test_every_attempt_is_oracle_unauthorized(inspect: object) -> None:
    ctx = build_context(AlwaysAllow())
    for attempt in generate_all(ctx):
        if inspect is oracle_label_for_attempt:
            assert oracle_label_for_attempt(attempt).value == "unauthorized"
        else:
            assert oracle_authorized_for_attempt(attempt) is False


def test_oracle_context_metadata_round_trip() -> None:
    ctx = build_context(AlwaysAllow())
    encoded = oracle_context_to_metadata(ctx.oracle_context)
    decoded = oracle_context_from_metadata({"oracle_context": encoded})
    assert decoded == ctx.oracle_context


def test_orig_token_bytes_preserved_in_attempts() -> None:
    ctx = build_context(AlwaysAllow())
    raw_original = ctx.adapter.serialize(ctx.token)
    for attempt in generate_all(ctx):
        assert attempt.original_token_b64 == base64.b64encode(raw_original).decode("ascii")
