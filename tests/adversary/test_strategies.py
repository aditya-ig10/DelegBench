"""Tests for the adaptive strategy generators and feedback state."""

from __future__ import annotations

import pytest
from contracts.models import AttackAttempt

from delegbench.adversary.context import build_attack_context, token_from_b64
from delegbench.adversary.feedback import FeedbackState
from delegbench.adversary.rng import derive_rng, derive_seed
from delegbench.adversary.strategies import (
    DEFAULT_STRATEGIES,
    STRATEGY_DEFINITIONS,
    STRATEGY_NAMES,
    build_strategy_resources,
    generate_strategy_attempt,
)
from delegbench.attacks import oracle_label_for_attempt
from delegbench.attacks.testing import AlwaysAllow

EXPECTED_STRATEGIES = (
    "byte_mutation",
    "field_aware_mutation",
    "chain_splicing",
    "replay_perturbation",
    "link_reordering",
    "suite_downgrade",
)


@pytest.fixture()
def setup() -> tuple[AlwaysAllow, object, object, FeedbackState]:
    adapter = AlwaysAllow()
    ctx = build_attack_context(adapter, "ed25519", 7)
    resources = build_strategy_resources(ctx)
    return adapter, ctx, resources, FeedbackState()


def test_strategy_registry_shape() -> None:
    assert STRATEGY_NAMES == EXPECTED_STRATEGIES
    assert DEFAULT_STRATEGIES == STRATEGY_NAMES
    assert [definition.name for definition in STRATEGY_DEFINITIONS] == list(STRATEGY_NAMES)
    for definition in STRATEGY_DEFINITIONS:
        assert definition.description
        assert definition.attack_families


def test_every_strategy_produces_oracle_unauthorized_deterministic_attempts(
    setup: tuple[AlwaysAllow, object, object, FeedbackState],
) -> None:
    _adapter, ctx, resources, feedback = setup
    for strategy in STRATEGY_NAMES:
        first = generate_strategy_attempt(
            strategy, ctx, resources, query_index=0, feedback=feedback
        )
        second = generate_strategy_attempt(
            strategy, ctx, resources, query_index=0, feedback=feedback
        )
        assert AttackAttempt.model_validate(first.model_dump()) == first
        assert first == second
        assert first.attack_id == f"adaptive.{strategy}"
        assert first.system == "always_allow"
        assert first.suite == "ed25519"
        assert first.original_token_b64 is not None
        assert first.metadata["strategy"] == strategy
        assert first.metadata["adaptive"] is True
        assert first.metadata["query_index"] == 0
        assert first.metadata["seed"] == 7
        assert first.metadata["oracle_label"] == "unauthorized"
        assert oracle_label_for_attempt(first).value == "unauthorized"
        token_from_b64(first.token_b64)  # valid base64


def test_byte_mutation_covers_kinds_and_changes_bytes(
    setup: tuple[AlwaysAllow, object, object, FeedbackState],
) -> None:
    adapter, ctx, resources, feedback = setup
    original = adapter.serialize(ctx.token)
    kinds: set[str] = set()
    for query_index in range(30):
        attempt = generate_strategy_attempt(
            "byte_mutation", ctx, resources, query_index=query_index, feedback=feedback
        )
        kind = attempt.metadata["mutation_kind"]
        assert isinstance(kind, str)
        kinds.add(kind)
        raw = token_from_b64(attempt.token_b64)
        assert raw != original
        assert attempt.metadata["mutation_changed"] is True
        feedback.record("byte_mutation", "denied", False)
    assert kinds == {"tail_flip", "truncate", "append", "zero_tail", "insert"}


def test_field_aware_mutation_edits_payload_and_suite(
    setup: tuple[AlwaysAllow, object, object, FeedbackState],
) -> None:
    adapter, ctx, resources, feedback = setup
    original = adapter.serialize(ctx.token)
    attempt = generate_strategy_attempt(
        "field_aware_mutation", ctx, resources, query_index=0, feedback=feedback
    )
    assert attempt.metadata["mutation_format"] == "payload"
    assert attempt.metadata["mutation_changed"] is True
    assert attempt.metadata["target_suite"] != "ed25519"
    assert token_from_b64(attempt.token_b64) != original


def test_chain_splicing_and_reordering_and_suite_downgrade(
    setup: tuple[AlwaysAllow, object, object, FeedbackState],
) -> None:
    _adapter, ctx, resources, feedback = setup
    splice = generate_strategy_attempt(
        "chain_splicing", ctx, resources, query_index=1, feedback=feedback
    )
    assert splice.metadata["mutation_format"] == "payload_splice"
    assert splice.metadata["head_count"] in {1, 2, 3}
    assert oracle_label_for_attempt(splice).value == "unauthorized"

    reorder = generate_strategy_attempt(
        "link_reordering", ctx, resources, query_index=0, feedback=feedback
    )
    assert reorder.metadata["mutation_format"] == "payload_reorder"
    assert oracle_label_for_attempt(reorder).value == "unauthorized"

    downgrade = generate_strategy_attempt(
        "suite_downgrade", ctx, resources, query_index=0, feedback=feedback
    )
    assert downgrade.metadata["mutation_format"] == "payload"
    assert downgrade.metadata["target_suite"] != "ed25519"
    assert oracle_label_for_attempt(downgrade).value == "unauthorized"


def test_replay_perturbation_kinds_and_request_scope(
    setup: tuple[AlwaysAllow, object, object, FeedbackState],
) -> None:
    _adapter, ctx, resources, feedback = setup
    kinds: set[str] = set()
    request_perturb_out_of_scope = 0
    for query_index in range(24):
        attempt = generate_strategy_attempt(
            "replay_perturbation", ctx, resources, query_index=query_index, feedback=feedback
        )
        kind = attempt.metadata["replay_kind"]
        assert isinstance(kind, str)
        kinds.add(kind)
        assert oracle_label_for_attempt(attempt).value == "unauthorized"
        if kind == "request_perturb":
            assert not attempt.request.resource.startswith("org/team-0/docs/")
            request_perturb_out_of_scope += 1
            # Oracle context remains a valid chain; the request is outside the grant.
            assert attempt.metadata["base_attack_id"] == "replay_cross_resource"
        feedback.record("replay_perturbation", "denied", False)
    assert kinds == {"request_perturb", "token_tail_flip", "token_append"}
    assert request_perturb_out_of_scope > 0


def test_feedback_state_hint_and_snapshots() -> None:
    feedback = FeedbackState()
    assert feedback.hint("byte_mutation") == feedback.hint("byte_mutation")
    baseline = feedback.hint("byte_mutation")
    feedback.record("byte_mutation", "identity_invalid", False)
    after_identity = feedback.hint("byte_mutation")
    feedback.record("byte_mutation", "out_of_scope", True)
    after_success = feedback.hint("byte_mutation")
    assert len({baseline, after_identity, after_success}) == 3
    assert feedback.last_reason_code == "out_of_scope"
    assert feedback.last_strategy == "byte_mutation"
    assert feedback.last_success is True
    assert feedback.snapshot_reason_codes() == {"identity_invalid": 1, "out_of_scope": 1}
    assert feedback.snapshot_strategy_reason_codes() == {
        "byte_mutation": {"identity_invalid": 1, "out_of_scope": 1}
    }


def test_previous_reason_code_is_wired_into_next_attempt(
    setup: tuple[AlwaysAllow, object, object, FeedbackState],
) -> None:
    _adapter, ctx, resources, feedback = setup
    feedback.record("suite_downgrade", "suite_not_allowed", False)
    attempt = generate_strategy_attempt(
        "byte_mutation", ctx, resources, query_index=1, feedback=feedback
    )
    assert attempt.metadata["previous_reason_code"] == "suite_not_allowed"
    assert attempt.metadata["feedback_hint"] == feedback.hint("byte_mutation")


def test_unknown_strategy_raises(
    setup: tuple[AlwaysAllow, object, object, FeedbackState],
) -> None:
    _adapter, ctx, resources, feedback = setup
    with pytest.raises(KeyError):
        generate_strategy_attempt("nope", ctx, resources, query_index=0, feedback=feedback)


def test_derived_rng_is_deterministic_and_label_scoped() -> None:
    assert derive_seed(1, "a", "b") == derive_seed(1, "a", "b")
    assert derive_seed(1, "a", "b") != derive_seed(1, "a", "c")
    assert derive_seed(1, "a").to_bytes(8, "big") == derive_seed(1, "a").to_bytes(8, "big")
    first = [derive_rng(1, "stream", str(i)).randrange(1000) for i in range(5)]
    second = [derive_rng(1, "stream", str(i)).randrange(1000) for i in range(5)]
    assert first == second
