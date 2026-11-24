"""Baseline tests for the pymacaroons-backed Macaroon adapter."""

from __future__ import annotations

import pytest
from contracts.enums import Action
from contracts.models import Decision, Request, Scope, Token
from pymacaroons import Macaroon

from delegbench.adapters.macaroon import REASON_CODES, MacaroonAdapter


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
        request_id="req-mac-1",
        resource=resource,
        action=action,
        args={"amount": amount},
    )


def _adapter(seed: int = 21) -> MacaroonAdapter:
    adapter = MacaroonAdapter()
    adapter.setup("hybrid-ed25519-mldsa65", seed)
    return adapter


def _scenario_decisions() -> dict[str, Decision]:
    seen: dict[str, Decision] = {}
    req = _req()

    adapter = _adapter(21)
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

    revoked_adapter = _adapter(22)
    revoked_root_agent = revoked_adapter.register_agent("root")
    revoked_alice = revoked_adapter.register_agent("alice")
    revoked_root = revoked_adapter.issue_root(revoked_root_agent, root_scope)
    revoked_leaf = revoked_adapter.delegate(
        revoked_root_agent, revoked_root, revoked_alice, leaf_scope
    )
    revoked_adapter.revoke(revoked_root_agent, revoked_root)
    seen["revoked"] = revoked_adapter.invoke(revoked_alice, revoked_leaf, req)

    widened_adapter = _adapter(23)
    widened_root_agent = widened_adapter.register_agent("root")
    widened_alice = widened_adapter.register_agent("alice")
    narrow_root = widened_adapter.issue_root(
        widened_root_agent,
        _scope(resource="agents/alice/**", caveats={"max_amount": 50}),
    )
    widened_scope = _scope(
        resource="agents/**",
        actions={Action.READ, Action.WRITE},
        caveats={},
    )
    widened_leaf = widened_adapter.delegate(
        widened_root_agent, narrow_root, widened_alice, widened_scope
    )
    seen["attenuation_failed"] = widened_adapter.invoke(widened_alice, widened_leaf, req)

    depth_adapter = _adapter(24)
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

    expired_adapter = _adapter(25)
    expired_adapter.clock = lambda: 100.0
    expired_root_agent = expired_adapter.register_agent("root")
    expired_root = expired_adapter.issue_root(
        expired_root_agent, _scope(resource="agents/**", expires_at=100.0)
    )
    seen["expired"] = expired_adapter.invoke(expired_root_agent, expired_root, req)

    sig_adapter = _adapter(26)
    sig_root_agent = sig_adapter.register_agent("root")
    sig_root = sig_adapter.issue_root(sig_root_agent, _scope(resource="agents/**"))
    raw = sig_adapter.serialize(sig_root).decode("ascii")
    macaroon = Macaroon.deserialize(raw)
    macaroon.signature = "00" * 32
    bad_sig = sig_root.model_copy(update={"payload": {"macaroon": macaroon.serialize()}})
    seen["invalid_signature"] = sig_adapter.invoke(sig_root_agent, bad_sig, req)

    malformed_adapter = _adapter(27)
    malformed_holder = malformed_adapter.register_agent("nobody")
    seen["malformed_token"] = malformed_adapter.invoke(
        malformed_holder, Token(system="macaroon"), req
    )

    uninitialised = MacaroonAdapter()
    seen["not_setup"] = uninitialised.invoke(
        uninitialised.register_agent("root"), Token(system="macaroon"), req
    )
    return seen


def test_every_reason_code_has_a_test() -> None:
    seen = _scenario_decisions()
    assert set(seen) == set(REASON_CODES)
    for code, decision in seen.items():
        assert decision.reason_code == code
        assert decision.allow is (code == "allowed")
        assert decision.trace


def test_caveat_attenuation_and_roundtrip() -> None:
    adapter = _adapter(31)
    root_agent = adapter.register_agent("root")
    alice = adapter.register_agent("alice")
    root = adapter.issue_root(root_agent, _scope(resource="agents/**"))
    leaf = adapter.delegate(root_agent, root, alice, _scope(resource="agents/alice/**"))
    assert len(adapter.serialize(leaf)) > len(adapter.serialize(root))

    raw = adapter.serialize(leaf)
    parsed = adapter.deserialize(raw)
    assert adapter.serialize(parsed) == raw
    assert parsed.chain_depth == 1
    assert adapter.invoke(alice, parsed, _req()).allow is True

    root_decision = adapter.invoke(root_agent, root, _req(resource="agents/bob/x"))
    child_decision = adapter.invoke(alice, leaf, _req(resource="agents/bob/x"))
    assert root_decision.allow is True
    assert child_decision.reason_code == "out_of_scope"


def test_macaroon_is_bearer_without_holder_proof() -> None:
    adapter = _adapter(32)
    root_agent = adapter.register_agent("root")
    alice = adapter.register_agent("alice")
    stolen_holder = adapter.register_agent("mallory")
    root = adapter.issue_root(root_agent, _scope(resource="agents/alice/**"))
    leaf = adapter.delegate(root_agent, root, alice, _scope(resource="agents/alice/**"))
    decision = adapter.invoke(stolen_holder, leaf, _req())
    assert decision.allow is True


def test_deserialize_and_serialize_errors_raise() -> None:
    adapter = _adapter(33)
    with pytest.raises(ValueError):
        adapter.deserialize(b"not-a-macaroon")
    with pytest.raises(ValueError):
        adapter.serialize(Token(system="macaroon"))


def test_revoking_parent_cascades_to_child() -> None:
    adapter = _adapter(34)
    root_agent = adapter.register_agent("root")
    alice = adapter.register_agent("alice")
    root = adapter.issue_root(root_agent, _scope(resource="agents/**"))
    leaf = adapter.delegate(root_agent, root, alice, _scope(resource="agents/alice/**"))
    adapter.revoke(root_agent, root.token_id or "")
    assert adapter.invoke(alice, leaf, _req()).reason_code == "revoked"
