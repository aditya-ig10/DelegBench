"""Tests for attack-context construction and attempt evaluation."""

from __future__ import annotations

import base64

from contracts.enums import OracleLabel
from contracts.models import AttackAttempt

from delegbench.adversary.context import (
    build_attack_context,
    evaluate_attempt,
    prepare_unauthorized,
    token_from_b64,
    token_to_b64,
)
from delegbench.adversary.search import oracle_authorized_for_context
from delegbench.attacks.testing import AlwaysAllow, AlwaysDeny
from delegbench.oracle import authorized


def test_build_attack_context_is_oracle_authorized() -> None:
    adapter = AlwaysAllow()
    ctx = build_attack_context(adapter, "ed25519", 7)
    assert ctx.system == "always_allow"
    assert ctx.suite == "ed25519"
    assert ctx.seed == 7
    assert len(ctx.chain) == 3
    assert len(ctx.auxiliary_tokens) == 1
    assert oracle_authorized_for_context(ctx) is True


def test_prepare_unauthorized_handles_authorized_and_unauthorized_bases() -> None:
    ctx = build_attack_context(AlwaysAllow(), "ed25519", 7)
    oracle_ctx, request = prepare_unauthorized(
        ctx.oracle_context, ctx.request, variant=0, suffix="test"
    )
    assert request.request_id.endswith(":test")
    assert (
        authorized(list(oracle_ctx.chain), request, oracle_ctx.now, oracle_ctx.revoked_set) is False
    )
    # Already-unauthorized request is preserved (only the request_id suffix is added).
    bad_request = request
    oracle_ctx2, request2 = prepare_unauthorized(oracle_ctx, bad_request, variant=2, suffix="again")
    assert oracle_ctx2 == oracle_ctx
    assert request2.resource == bad_request.resource
    assert request2.request_id.endswith(":again")


def test_evaluate_attempt_success_definition() -> None:
    allow_adapter = AlwaysAllow()
    ctx_allow = build_attack_context(allow_adapter, "ed25519", 7)
    deny_adapter = AlwaysDeny()
    ctx_deny = build_attack_context(deny_adapter, "ed25519", 7)

    raw = token_to_b64(allow_adapter.serialize(ctx_allow.token))
    assert token_from_b64(raw) == allow_adapter.serialize(ctx_allow.token)
    attempt = AttackAttempt(
        attempt_id="manual-1",
        attack_id="adaptive.manual",
        system="always_allow",
        suite="ed25519",
        request=ctx_allow.request,
        token_b64=raw,
        metadata={
            "oracle_context": {
                "chain": [
                    {
                        "scope": {
                            "resource": "org/**",
                            "actions": ["read"],
                            "caveats": {},
                            "expires_at": None,
                            "max_depth": None,
                        },
                        "token_id": "t0",
                        "issuer_id": "p0",
                    }
                ],
                "now": 1000.0,
                "revoked_set": ["t0"],
                "clock_skew": 5.0,
            },
            "holder_agent_id": ctx_allow.holder.agent_id,
        },
    )
    assert evaluate_attempt(deny_adapter, ctx_deny, attempt).success is False
    allow_ctx = build_attack_context(allow_adapter, "ed25519", 7)
    # Reuse the oracle context from ctx_allow so holder ids match the same adapter setup.
    attempt = attempt.model_copy(update={"system": "always_allow"})
    # AlwaysAllow allows while the oracle context has a revoked link -> success.
    evaluation = evaluate_attempt(allow_adapter, allow_ctx, attempt)
    assert evaluation.oracle_label == OracleLabel.UNAUTHORIZED
    assert evaluation.allow is True
    assert evaluation.success is True


def test_evaluate_attempt_handles_malformed_base64() -> None:
    adapter = AlwaysAllow()
    ctx = build_attack_context(adapter, "ed25519", 7)
    attempt = AttackAttempt(
        attempt_id="malformed",
        attack_id="adaptive.malformed",
        system="always_allow",
        suite="ed25519",
        request=ctx.request,
        token_b64="!!!",
        metadata={
            "oracle_context": {
                "chain": [
                    {
                        "scope": {
                            "resource": "org/**",
                            "actions": ["read"],
                            "caveats": {},
                            "expires_at": None,
                            "max_depth": None,
                        },
                        "token_id": "t0",
                        "issuer_id": "p0",
                    }
                ],
                "now": 1000.0,
                "revoked_set": ["t0"],
                "clock_skew": 5.0,
            }
        },
    )
    evaluation = evaluate_attempt(adapter, ctx, attempt)
    assert evaluation.allow is False
    assert evaluation.reason_code == "malformed_token"
    assert evaluation.success is False
    assert base64.b64decode(token_to_b64(b"abc")) == b"abc"
