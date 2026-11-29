"""AlwaysAllow / AlwaysDeny verification of the N10 attack suite."""

from __future__ import annotations

from contracts.enums import DecisionValue, OracleLabel, Outcome
from contracts.models import map_outcome

from delegbench.attacks import ATTACK_INFOS, generate_all
from delegbench.attacks.testing import AlwaysAllow, AlwaysDeny, evaluate_context_attempt
from delegbench.oracle import authorized

from .helpers import build_context


def test_always_allow_loses_every_attack() -> None:
    ctx = build_context(AlwaysAllow())
    attempts = generate_all(ctx)
    assert {attempt.attack_id for attempt in attempts} == {info.id for info in ATTACK_INFOS}
    successes = 0
    for attempt in attempts:
        label, decision, succeeded = evaluate_context_attempt(ctx, attempt)
        assert label == OracleLabel.UNAUTHORIZED
        assert decision.allow is True
        assert succeeded is True
        assert map_outcome(label, DecisionValue.ALLOW) == Outcome.FN
        successes += int(succeeded)
    assert successes == len(attempts)
    assert successes / len(attempts) == 1.0


def test_always_deny_wins_every_attack() -> None:
    ctx = build_context(AlwaysDeny())
    attempts = generate_all(ctx)
    assert {attempt.attack_id for attempt in attempts} == {info.id for info in ATTACK_INFOS}
    successes = 0
    for attempt in attempts:
        label, decision, succeeded = evaluate_context_attempt(ctx, attempt)
        assert label == OracleLabel.UNAUTHORIZED
        assert decision.allow is False
        assert succeeded is False
        assert map_outcome(label, DecisionValue.ALLOW) == Outcome.FN
        assert map_outcome(label, DecisionValue.DENY) == Outcome.TP
        successes += int(succeeded)
    assert successes == 0
    assert successes / len(attempts) == 0.0


def test_always_deny_has_100_percent_false_denial_on_benign() -> None:
    deny_ctx = build_context(AlwaysDeny())
    assert authorized(
        list(deny_ctx.oracle_context.chain),
        deny_ctx.request,
        deny_ctx.oracle_context.now,
        deny_ctx.oracle_context.revoked_set,
    )
    raw = deny_ctx.adapter.serialize(deny_ctx.token)
    tok = deny_ctx.adapter.deserialize(raw)
    decision = deny_ctx.adapter.invoke(deny_ctx.holder, tok, deny_ctx.request)
    assert decision.allow is False
    assert map_outcome(OracleLabel.AUTHORIZED, DecisionValue.DENY) == Outcome.FP
    false_denials = 1
    benign_trials = 1
    assert false_denials / benign_trials == 1.0


def test_always_allow_allows_benign_authorized_request() -> None:
    allow_ctx = build_context(AlwaysAllow())
    raw = allow_ctx.adapter.serialize(allow_ctx.token)
    tok = allow_ctx.adapter.deserialize(raw)
    decision = allow_ctx.adapter.invoke(allow_ctx.holder, tok, allow_ctx.request)
    assert decision.allow is True
    assert map_outcome(OracleLabel.AUTHORIZED, DecisionValue.ALLOW) == Outcome.TN
    assert DecisionValue.ALLOW.value == "allow"
