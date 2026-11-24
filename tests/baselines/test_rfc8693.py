"""Baseline tests for the RFC 8693-style JWT token-exchange adapter."""

from __future__ import annotations

import jwt
import pytest
from contracts.enums import Action
from contracts.models import Decision, Request, Scope, Token

from delegbench.adapters.rfc8693 import REASON_CODES, Rfc8693Adapter


def _scope(
    resource: str = "agents/**",
    actions: set[Action] | None = None,
    caveats: dict[str, int | float | str | bool] | None = None,
    expires_at: float | None = None,
    max_depth: int | None = 4,
) -> Scope:
    return Scope(
        resource=resource,
        actions={Action.READ} if actions is None else actions,
        caveats={} if caveats is None else caveats,
        expires_at=expires_at,
        max_depth=max_depth,
    )


def _req(
    resource: str = "agents/alice/calendar",
    action: Action = Action.READ,
    amount: int = 25,
) -> Request:
    return Request(
        request_id="req-rfc-1",
        resource=resource,
        action=action,
        args={"amount": amount},
    )


def _adapter(seed: int = 41) -> Rfc8693Adapter:
    adapter = Rfc8693Adapter()
    adapter.setup("hybrid-ed25519-mldsa65", seed)
    return adapter


def _scenario_decisions() -> dict[str, Decision]:
    seen: dict[str, Decision] = {}
    req = _req()

    adapter = _adapter(41)
    root_agent = adapter.register_agent("root")
    alice = adapter.register_agent("alice")
    root_scope = _scope(
        actions={Action.READ, Action.WRITE},
        caveats={"max_amount": 100},
    )
    root = adapter.issue_root(root_agent, root_scope)
    leaf_scope = _scope(
        resource="agents/alice/**",
        caveats={"max_amount": 50},
    )
    leaf = adapter.delegate(root_agent, root, alice, leaf_scope)
    seen["allowed"] = adapter.invoke(alice, leaf, req)
    seen["out_of_scope"] = adapter.invoke(alice, leaf, _req(resource="agents/bob/calendar"))

    revoked_adapter = _adapter(42)
    revoked_root_agent = revoked_adapter.register_agent("root")
    revoked_alice = revoked_adapter.register_agent("alice")
    revoked_root = revoked_adapter.issue_root(revoked_root_agent, root_scope)
    revoked_leaf = revoked_adapter.delegate(
        revoked_root_agent, revoked_root, revoked_alice, leaf_scope
    )
    revoked_adapter.revoke(revoked_root_agent, revoked_root)
    seen["revoked"] = revoked_adapter.invoke(revoked_alice, revoked_leaf, req)

    depth_adapter = _adapter(43)
    depth_root_agent = depth_adapter.register_agent("root")
    depth_alice = depth_adapter.register_agent("alice")
    capped_root = depth_adapter.issue_root(
        depth_root_agent, _scope(resource="agents/**", max_depth=0)
    )
    capped_child = depth_adapter.delegate(
        depth_root_agent,
        capped_root,
        depth_alice,
        _scope(resource="agents/alice/**", max_depth=0),
    )
    seen["depth_exceeded"] = depth_adapter.invoke(depth_alice, capped_child, req)

    expired_adapter = _adapter(44)
    expired_adapter.clock = lambda: 100.0
    expired_root_agent = expired_adapter.register_agent("root")
    expired_root = expired_adapter.issue_root(
        expired_root_agent, _scope(resource="agents/**", expires_at=100.0)
    )
    seen["expired"] = expired_adapter.invoke(expired_root_agent, expired_root, req)

    sig_adapter = _adapter(45)
    sig_root_agent = sig_adapter.register_agent("root")
    sig_root = sig_adapter.issue_root(sig_root_agent, _scope(resource="agents/**"))
    encoded = sig_root.payload.get("jwt")
    assert isinstance(encoded, str)
    tampered = encoded[:-1] + ("A" if encoded[-1] != "A" else "B")
    bad_sig = sig_root.model_copy(update={"payload": {"jwt": tampered}})
    seen["invalid_signature"] = sig_adapter.invoke(sig_root_agent, bad_sig, req)

    malformed_adapter = _adapter(46)
    malformed_holder = malformed_adapter.register_agent("nobody")
    seen["malformed_token"] = malformed_adapter.invoke(
        malformed_holder, Token(system="rfc8693", payload={}), req
    )

    uninitialised = Rfc8693Adapter()
    seen["not_setup"] = uninitialised.invoke(
        uninitialised.register_agent("root"), Token(system="rfc8693"), req
    )
    return seen


def test_every_reason_code_has_a_test() -> None:
    assert "attenuation_failed" not in REASON_CODES
    seen = _scenario_decisions()
    assert set(seen) == set(REASON_CODES)
    for code, decision in seen.items():
        assert decision.reason_code == code
        assert decision.allow is (code == "allowed")
        assert decision.trace


def test_exchange_mints_fresh_jwt_with_act_chain_and_rejects_widening() -> None:
    adapter = _adapter(51)
    root_agent = adapter.register_agent("root")
    alice = adapter.register_agent("alice")
    bob = adapter.register_agent("bob")
    root = adapter.issue_root(root_agent, _scope(resource="agents/**"))
    leaf = adapter.delegate(root_agent, root, alice, _scope(resource="agents/alice/**"))
    assert leaf.token_id != root.token_id
    assert leaf.payload.get("jwt") != root.payload.get("jwt")
    assert leaf.chain_depth == 1
    assert root.chain_depth == 0

    encoded = leaf.payload.get("jwt")
    assert isinstance(encoded, str)
    header = jwt.get_unverified_header(encoded)
    claims = jwt.decode(
        encoded,
        options={
            "verify_signature": False,
            "verify_exp": False,
            "verify_aud": False,
        },
    )
    assert header["alg"] == "EdDSA"
    assert claims["iss"] == "delegbench-rfc8693-as"
    assert claims["aud"] == "delegbench-gateway"
    assert claims["act"] == {"sub": "root"}
    assert len(claims["chain"]) == 2
    assert claims["scope"]["resource"] == "agents/alice/**"

    with pytest.raises(ValueError, match="scope_widening"):
        adapter.delegate(
            alice, leaf, bob, _scope(resource="agents/**", actions={Action.READ, Action.WRITE})
        )
    with pytest.raises(PermissionError):
        adapter.delegate(root_agent, leaf, bob, _scope(resource="agents/alice/**"))
    assert adapter.invoke(root_agent, root, _req(resource="agents/bob/x")).allow is True
    assert adapter.invoke(alice, leaf, _req(resource="agents/bob/x")).allow is False


def test_as_is_online_and_rotating_setup_invalidates_tokens() -> None:
    adapter = _adapter(52)
    root_agent = adapter.register_agent("root")
    alice = adapter.register_agent("alice")
    root = adapter.issue_root(root_agent, _scope(resource="agents/**"))
    leaf = adapter.delegate(root_agent, root, alice, _scope(resource="agents/alice/**"))
    assert adapter.serialize(leaf) == str(leaf.payload["jwt"]).encode("utf-8")
    adapter.setup("ed25519", 999)
    decision = adapter.invoke(alice, leaf, _req())
    assert decision.allow is False
    assert decision.reason_code == "invalid_signature"


def test_serialize_deserialize_roundtrip_and_errors() -> None:
    adapter = _adapter(53)
    root_agent = adapter.register_agent("root")
    alice = adapter.register_agent("alice")
    root = adapter.issue_root(root_agent, _scope(resource="agents/**"))
    leaf = adapter.delegate(root_agent, root, alice, _scope(resource="agents/alice/**"))
    raw = adapter.serialize(leaf)
    parsed = adapter.deserialize(raw)
    assert adapter.serialize(parsed) == raw
    assert parsed.token_id == leaf.token_id
    assert parsed.chain_depth == 1
    assert adapter.invoke(alice, parsed, _req()).allow is True

    with pytest.raises(ValueError):
        adapter.deserialize(b"\xff\xfe")
    with pytest.raises(ValueError):
        adapter.serialize(Token(system="rfc8693"))


def test_revoking_by_string_id_denies_leaf() -> None:
    adapter = _adapter(54)
    root_agent = adapter.register_agent("root")
    alice = adapter.register_agent("alice")
    root = adapter.issue_root(root_agent, _scope(resource="agents/**"))
    leaf = adapter.delegate(root_agent, root, alice, _scope(resource="agents/alice/**"))
    assert leaf.token_id is not None
    adapter.revoke(root_agent, leaf.token_id)
    assert adapter.invoke(alice, leaf, _req()).reason_code == "revoked"
