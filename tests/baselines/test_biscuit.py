"""Baseline tests for the biscuit-python-backed Biscuit adapter."""

from __future__ import annotations

import base64

import biscuit_auth as biscuit
import pytest
from contracts.enums import Action
from contracts.models import Decision, Request, Scope, Token

from delegbench.adapters.biscuit import REASON_CODES, BiscuitAdapter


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
        request_id="req-bis-1",
        resource=resource,
        action=action,
        args={"amount": amount},
    )


def _adapter(seed: int = 61) -> BiscuitAdapter:
    adapter = BiscuitAdapter()
    adapter.setup("hybrid-ed25519-mldsa65", seed)
    return adapter


def _scenario_decisions() -> dict[str, Decision]:
    seen: dict[str, Decision] = {}
    req = _req()

    adapter = _adapter(61)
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

    revoked_adapter = _adapter(62)
    revoked_root_agent = revoked_adapter.register_agent("root")
    revoked_alice = revoked_adapter.register_agent("alice")
    revoked_root = revoked_adapter.issue_root(revoked_root_agent, root_scope)
    revoked_leaf = revoked_adapter.delegate(
        revoked_root_agent, revoked_root, revoked_alice, leaf_scope
    )
    revoked_adapter.revoke(revoked_root_agent, revoked_root)
    seen["revoked"] = revoked_adapter.invoke(revoked_alice, revoked_leaf, req)

    widened_adapter = _adapter(63)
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

    depth_adapter = _adapter(64)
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

    expired_adapter = _adapter(65)
    expired_adapter.clock = lambda: 100.0
    expired_root_agent = expired_adapter.register_agent("root")
    expired_root = expired_adapter.issue_root(
        expired_root_agent, _scope(resource="agents/**", expires_at=100.0)
    )
    seen["expired"] = expired_adapter.invoke(expired_root_agent, expired_root, req)

    sig_adapter = _adapter(66)
    sig_root_agent = sig_adapter.register_agent("root")
    sig_root = sig_adapter.issue_root(sig_root_agent, _scope(resource="agents/**"))
    raw = bytearray(sig_adapter.serialize(sig_root))
    raw[-1] ^= 0x01
    bad_token = sig_root.model_copy(
        update={"payload": {"biscuit": base64.b64encode(bytes(raw)).decode("ascii")}}
    )
    seen["invalid_signature"] = sig_adapter.invoke(sig_root_agent, bad_token, req)

    malformed_adapter = _adapter(67)
    malformed_holder = malformed_adapter.register_agent("nobody")
    seen["malformed_token"] = malformed_adapter.invoke(
        malformed_holder, Token(system="biscuit", payload={}), req
    )

    uninitialised = BiscuitAdapter()
    seen["not_setup"] = uninitialised.invoke(
        uninitialised.register_agent("root"), Token(system="biscuit"), req
    )
    return seen


def test_every_reason_code_has_a_test() -> None:
    seen = _scenario_decisions()
    assert set(seen) == set(REASON_CODES)
    for code, decision in seen.items():
        assert decision.reason_code == code
        assert decision.allow is (code == "allowed")
        assert decision.trace


def test_blocks_are_real_and_roundtrip() -> None:
    adapter = _adapter(71)
    root_agent = adapter.register_agent("root")
    alice = adapter.register_agent("alice")
    root = adapter.issue_root(root_agent, _scope(resource="agents/**"))
    leaf = adapter.delegate(root_agent, root, alice, _scope(resource="agents/alice/**"))
    root_raw = adapter.serialize(root)
    leaf_raw = adapter.serialize(leaf)
    assert len(leaf_raw) > len(root_raw)
    assert biscuit.UnverifiedBiscuit.from_bytes(root_raw).block_count() == 1
    leaf_unverified = biscuit.UnverifiedBiscuit.from_bytes(leaf_raw)
    assert leaf_unverified.block_count() == 2
    assert leaf_unverified.revocation_ids

    parsed = adapter.deserialize(leaf_raw)
    assert adapter.serialize(parsed) == leaf_raw
    assert parsed.chain_depth == 1
    assert adapter.invoke(alice, parsed, _req()).allow is True


def test_offline_key_binding_and_fresh_instance_same_seed() -> None:
    first = _adapter(72)
    root_agent = first.register_agent("root")
    alice = first.register_agent("alice")
    root = first.issue_root(root_agent, _scope(resource="agents/**"))
    leaf = first.delegate(root_agent, root, alice, _scope(resource="agents/alice/**"))
    raw = first.serialize(leaf)

    same_seed = _adapter(72)
    same_holder = same_seed.register_agent("alice")
    parsed = same_seed.deserialize(raw)
    assert parsed.token_id == leaf.token_id
    assert same_seed.invoke(same_holder, parsed, _req()).allow is True

    other_seed = _adapter(73)
    other_holder = other_seed.register_agent("alice")
    untrusted = other_seed.deserialize(raw)
    assert untrusted.token_id is None
    decision = other_seed.invoke(other_holder, untrusted, _req())
    assert decision.allow is False
    assert decision.reason_code == "invalid_signature"


def test_datalog_authorizer_and_scope_denials() -> None:
    adapter = _adapter(74)
    root_agent = adapter.register_agent("root")
    alice = adapter.register_agent("alice")
    root = adapter.issue_root(
        root_agent,
        _scope(
            resource="agents/**",
            actions={Action.READ, Action.WRITE},
            caveats={"max_amount": 100},
        ),
    )
    leaf = adapter.delegate(
        root_agent,
        root,
        alice,
        _scope(resource="agents/alice/**", caveats={"max_amount": 50}),
    )
    assert adapter.invoke(alice, leaf, _req(action=Action.WRITE)).reason_code == "out_of_scope"
    assert adapter.invoke(alice, leaf, _req(amount=100)).reason_code == "out_of_scope"
    assert adapter.invoke(alice, leaf, _req()).allow is True


def test_revoke_leaf_only_leaves_root_usable() -> None:
    adapter = _adapter(75)
    root_agent = adapter.register_agent("root")
    alice = adapter.register_agent("alice")
    root = adapter.issue_root(root_agent, _scope(resource="agents/**"))
    leaf = adapter.delegate(root_agent, root, alice, _scope(resource="agents/alice/**"))
    adapter.revoke(root_agent, leaf)
    assert adapter.invoke(alice, leaf, _req()).reason_code == "revoked"
    assert adapter.invoke(root_agent, root, _req(resource="agents/bob/x")).allow is True


def test_logical_state_is_seed_deterministic_despite_ephemeral_wire_keys() -> None:
    runs = []
    for _ in range(2):
        adapter = _adapter(77)
        root_agent = adapter.register_agent("root")
        alice = adapter.register_agent("alice")
        root = adapter.issue_root(root_agent, _scope(resource="agents/**"))
        leaf = adapter.delegate(root_agent, root, alice, _scope(resource="agents/alice/**"))
        decision = adapter.invoke(alice, leaf, _req())
        runs.append((root, leaf, decision))
    (root_a, leaf_a, decision_a), (root_b, leaf_b, decision_b) = runs
    assert root_a.token_id == root_b.token_id
    assert leaf_a.token_id == leaf_b.token_id
    assert leaf_a.chain_depth == leaf_b.chain_depth == 1
    assert decision_a == decision_b


def test_serialize_deserialize_errors_raise() -> None:
    adapter = _adapter(76)
    with pytest.raises(ValueError):
        adapter.deserialize(b"not-a-biscuit")
    with pytest.raises(ValueError):
        adapter.serialize(Token(system="biscuit"))
