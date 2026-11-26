"""Shared adapter conformance suite (N08; extensible by N11/N13)."""

from __future__ import annotations

import pytest
from contracts.enums import Action, Capability
from contracts.models import Decision, Request, Scope, Token

from delegbench.adapters import Adapter
from tests.conformance.conftest import AdapterSpec


def _root_scope() -> Scope:
    return Scope(
        resource="agents/**",
        actions={Action.READ, Action.WRITE},
        caveats={"max_amount": 100},
        max_depth=4,
    )


def _alice_scope() -> Scope:
    return Scope(
        resource="agents/alice/**",
        actions={Action.READ},
        caveats={"max_amount": 50},
        max_depth=4,
    )


def _bob_scope() -> Scope:
    return Scope(
        resource="agents/alice/calendar",
        actions={Action.READ},
        caveats={"max_amount": 50},
        max_depth=4,
    )


def _request(
    resource: str = "agents/alice/calendar",
    action: Action = Action.READ,
    amount: int = 25,
) -> Request:
    return Request(
        request_id="req-conf-1",
        resource=resource,
        action=action,
        args={"amount": amount},
    )


def test_metadata_and_capabilities(adapter: Adapter, adapter_spec: AdapterSpec) -> None:
    assert adapter.name == adapter_spec.name
    assert isinstance(adapter.version, str) and adapter.version
    assert isinstance(adapter.reimplementation, bool)
    caps = adapter.caps()
    assert isinstance(caps, set)
    assert caps <= set(Capability)


def test_setup_accepts_classical_and_pqc_suites(adapter: Adapter) -> None:
    for suite in ("ed25519", "mldsa65", "hybrid-ed25519-mldsa65"):
        adapter.setup(suite, 3)
        adapter.register_agent("root")


def test_issue_delegate_and_invoke_allow(adapter: Adapter) -> None:
    adapter.setup("ed25519", 11)
    root_agent = adapter.register_agent("root")
    alice = adapter.register_agent("alice")
    bob = adapter.register_agent("bob")
    root = adapter.issue_root(root_agent, _root_scope())
    delegated = adapter.delegate(root_agent, root, alice, _alice_scope())
    leaf = adapter.delegate(alice, delegated, bob, _bob_scope())

    assert root.system == adapter.name
    assert leaf.system == adapter.name
    assert root.chain_depth == 0
    assert delegated.chain_depth == 1
    assert leaf.chain_depth == 2
    assert len(adapter.serialize(root)) > 0
    assert len(adapter.serialize(leaf)) > 0

    decision = adapter.invoke(bob, leaf, _request())
    assert isinstance(decision, Decision)
    assert decision.allow is True
    assert decision.reason_code == "allowed"
    assert decision.trace


def test_invoke_denies_out_of_scope_resource_action_caveat(adapter: Adapter) -> None:
    adapter.setup("ed25519", 12)
    root_agent = adapter.register_agent("root")
    alice = adapter.register_agent("alice")
    root = adapter.issue_root(root_agent, _root_scope())
    leaf = adapter.delegate(root_agent, root, alice, _alice_scope())

    for request in (
        _request(resource="agents/bob/calendar"),
        _request(action=Action.WRITE),
        _request(amount=100),
    ):
        decision = adapter.invoke(alice, leaf, request)
        assert decision.allow is False
        assert decision.reason_code == "out_of_scope"
        assert decision.trace


def test_serialize_deserialize_roundtrip(adapter: Adapter) -> None:
    adapter.setup("ed25519", 13)
    root_agent = adapter.register_agent("root")
    alice = adapter.register_agent("alice")
    root = adapter.issue_root(root_agent, _root_scope())
    leaf = adapter.delegate(root_agent, root, alice, _alice_scope())

    raw = adapter.serialize(leaf)
    parsed = adapter.deserialize(raw)
    assert adapter.serialize(parsed) == raw
    assert parsed.system == adapter.name
    assert parsed.chain_depth == leaf.chain_depth
    decision = adapter.invoke(alice, parsed, _request())
    assert decision.allow is True


def test_same_seed_is_deterministic(adapter_spec: AdapterSpec) -> None:
    first = adapter_spec.factory()
    second = adapter_spec.factory()
    outputs = []
    for adapter in (first, second):
        adapter.setup("ed25519", 14)
        root_agent = adapter.register_agent("root")
        alice = adapter.register_agent("alice")
        root = adapter.issue_root(root_agent, _root_scope())
        leaf = adapter.delegate(root_agent, root, alice, _alice_scope())
        decision = adapter.invoke(alice, leaf, _request())
        outputs.append(
            (
                root,
                leaf,
                decision,
                adapter.serialize(root),
                adapter.serialize(leaf),
            )
        )
    root_a, leaf_a, decision_a, raw_root_a, raw_leaf_a = outputs[0]
    root_b, leaf_b, decision_b, raw_root_b, raw_leaf_b = outputs[1]
    for left, right in ((root_a, root_b), (leaf_a, leaf_b)):
        assert left.system == right.system
        assert left.suite == right.suite
        assert left.token_id == right.token_id
        assert left.chain_depth == right.chain_depth
        assert left.link_bytes == right.link_bytes
    assert decision_a == decision_b
    if adapter_spec.byte_deterministic:
        assert raw_root_a == raw_root_b
        assert raw_leaf_a == raw_leaf_b
        assert root_a.payload == root_b.payload
        assert leaf_a.payload == leaf_b.payload


def test_revocation_when_claimed(adapter: Adapter) -> None:
    adapter.setup("ed25519", 15)
    root_agent = adapter.register_agent("root")
    alice = adapter.register_agent("alice")
    root = adapter.issue_root(root_agent, _root_scope())
    leaf = adapter.delegate(root_agent, root, alice, _alice_scope())
    if Capability.REVOCATION not in adapter.caps():
        pytest.skip("adapter does not claim revocation")
    adapter.revoke(root_agent, root)
    decision = adapter.invoke(alice, leaf, _request())
    assert decision.allow is False
    assert decision.reason_code == "revoked"


def test_not_setup_token_is_denied(adapter: Adapter) -> None:
    decision = adapter.invoke(
        adapter.register_agent("nobody"),
        Token(system=adapter.name),
        _request(),
    )
    assert decision.allow is False
    assert decision.reason_code == "not_setup"
