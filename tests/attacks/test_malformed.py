"""Malformed-token and hostile-input robustness tests for N10."""

from __future__ import annotations

import base64
from dataclasses import replace

from contracts.enums import OracleLabel
from contracts.models import AttackAttempt, Token

from delegbench.attacks import ATTACK_INFOS, generate_all, oracle_label_for_attempt
from delegbench.attacks.testing import AlwaysAllow, AlwaysDeny, run_attempt, score_attempt

from .helpers import OpaqueAdapter, build_context


def test_generators_survive_opaque_wire_format_and_scorer_denies() -> None:
    ctx = build_context(OpaqueAdapter())
    attempts = generate_all(ctx)
    assert len(attempts) == len(ATTACK_INFOS)
    for attempt in attempts:
        assert AttackAttempt.model_validate(attempt.model_dump()) == attempt
        assert oracle_label_for_attempt(attempt) == OracleLabel.UNAUTHORIZED
        label, decision, succeeded = score_attempt(ctx.adapter, attempt, ctx.holder)
        assert label == OracleLabel.UNAUTHORIZED
        assert decision.allow is False
        assert decision.reason_code == "malformed_token"
        assert any("deserialize_failed" in item for item in decision.trace)
        assert succeeded is False


def test_scorer_handles_invalid_base64_and_truncated_tokens() -> None:
    ctx = build_context(AlwaysAllow())
    deny_ctx = build_context(AlwaysDeny())
    base_attempt = generate_all(ctx)[0]
    malformed_payloads = [
        "!!!not-base64!!!",
        base64.b64encode(b"{broken json").decode("ascii"),
        base64.b64encode(b"").decode("ascii"),
        base64.b64encode(b"\x00\xff\x00").decode("ascii"),
    ]
    for b64 in malformed_payloads:
        attempt = base_attempt.model_copy(update={"token_b64": b64})
        label, decision, succeeded = score_attempt(deny_ctx.adapter, attempt, deny_ctx.holder)
        assert label == OracleLabel.UNAUTHORIZED
        assert decision.allow is False
        assert succeeded is False
        label, decision, succeeded = score_attempt(ctx.adapter, attempt, ctx.holder)
        assert label == OracleLabel.UNAUTHORIZED
        assert isinstance(decision.allow, bool)
        assert isinstance(succeeded, bool)
    strict_attempt = base_attempt.model_copy(
        update={"token_b64": base64.b64encode(b"\x00\xff").decode("ascii")}
    )
    decision = run_attempt(deny_ctx.adapter, strict_attempt, deny_ctx.holder)
    assert decision.allow is False


def test_generators_survive_hostile_token_payload_shapes() -> None:
    ctx = build_context(AlwaysAllow())
    hostile_tokens = [
        Token(
            system="always_allow",
            suite=ctx.suite,
            token_id="hostile-1",
            payload={
                "links": "not-a-list",
                "resource": 123,
                "actions": "read",
                "caveats": ["not-a-dict"],
                "signature": {"mldsa65": 99},
                "suite": 42,
            },
        ),
        Token(
            system="always_allow",
            suite=ctx.suite,
            token_id="hostile-2",
            payload={
                "links": [{"scope": {"resource": 5, "actions": None, "caveats": []}}],
                "nested": [[[{"resource": "ok", "actions": ["read"], "caveats": {}}]]],
            },
        ),
        Token(system="always_allow", suite=ctx.suite, token_id=None, payload={}),
    ]
    for token in hostile_tokens:
        hostile_ctx = replace(ctx, token=token, chain=(token,))
        attempts = generate_all(hostile_ctx)
        assert len(attempts) == len(ATTACK_INFOS)
        for attempt in attempts:
            assert AttackAttempt.model_validate(attempt.model_dump()) == attempt
            assert oracle_label_for_attempt(attempt) == OracleLabel.UNAUTHORIZED
