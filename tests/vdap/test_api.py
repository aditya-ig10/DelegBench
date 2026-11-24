"""Basic API, metadata, capabilities and lifecycle tests for VdapAdapter."""

from __future__ import annotations

import math

import pytest
from contracts.enums import Action, Capability
from contracts.models import AgentHandle, Request, Scope, Token

from delegbench.adapters.base import Adapter
from delegbench.adapters.vdap import (
    DEFAULT_AUDIENCE,
    DEFAULT_CLOCK_SKEW_SECONDS,
    DEFAULT_MAX_REPLAY_ENTRIES,
    DEFAULT_NONCE_TTL_SECONDS,
    DEFAULT_PROOF_FRESHNESS_SECONDS,
    REASON_CODES,
    VdapAdapter,
)
from delegbench.adapters.vdap.replay import ReplayCache
from delegbench.pqc import UnknownSuiteError
from tests.vdap.helpers import FixedClock, make_adapter, make_request, root_scope


def _dummy_token() -> Token:
    return Token(system="vdap", suite="ed25519", payload={})


def test_metadata_and_exports() -> None:
    adapter = VdapAdapter()
    assert isinstance(adapter, Adapter)
    assert adapter.name == "vdap"
    assert adapter.version
    assert adapter.reimplementation is False
    assert DEFAULT_AUDIENCE == "gateway"
    assert DEFAULT_CLOCK_SKEW_SECONDS == 0.5
    assert DEFAULT_PROOF_FRESHNESS_SECONDS == 5.0
    assert DEFAULT_NONCE_TTL_SECONDS == 300.0
    assert DEFAULT_MAX_REPLAY_ENTRIES == 4096


def test_capabilities_are_verified_subset() -> None:
    caps = VdapAdapter().caps()
    assert caps == {
        Capability.ATTENUATION,
        Capability.CHAIN_BINDING,
        Capability.POP,
        Capability.REPLAY_PROTECTION,
        Capability.REVOCATION,
        Capability.PQC,
        Capability.OFFLINE_VERIFY,
        Capability.DOWNGRADE_PROTECTION,
    }
    assert Capability.AGGREGATE_POLICY not in caps


def test_reason_codes_are_unique_and_expected() -> None:
    assert "allowed" in REASON_CODES
    assert {
        "not_setup",
        "malformed_token",
        "suite_not_allowed",
        "identity_invalid",
        "chain_binding_failed",
        "attenuation_failed",
        "temporal_invalid",
        "pop_invalid",
        "proof_stale",
        "replay_detected",
        "revoked",
        "audience_mismatch",
        "out_of_scope",
    } <= REASON_CODES
    assert len(REASON_CODES) == 14


def test_invoke_before_setup_is_not_setup() -> None:
    adapter = VdapAdapter(clock=FixedClock())
    decision = adapter.invoke(
        AgentHandle(agent_id="alice"),
        _dummy_token(),
        make_request("early"),
    )
    assert decision.allow is False
    assert decision.reason_code == "not_setup"
    assert decision.trace == ["setup:fail", "deny:not_setup"]


def test_register_agent_before_setup_is_identity_passthrough() -> None:
    adapter = VdapAdapter()
    handle = adapter.register_agent("alice")
    assert handle == AgentHandle(agent_id="alice")


def test_mutating_operations_require_setup() -> None:
    adapter = VdapAdapter(clock=FixedClock())
    root = AgentHandle(agent_id="root")
    alice = AgentHandle(agent_id="alice")
    scope = root_scope()
    with pytest.raises(RuntimeError):
        adapter.issue_root(root, scope)
    with pytest.raises(RuntimeError):
        adapter.delegate(root, _dummy_token(), alice, scope)
    with pytest.raises(RuntimeError):
        adapter.revoke(root, "target")
    with pytest.raises(RuntimeError):
        adapter.make_invocation_proof(alice, _dummy_token(), make_request("x"))
    with pytest.raises(RuntimeError):
        adapter.build_invocation_proof(
            alice,
            token_digest="00" * 32,
            method="read",
            resource="org/x",
            args_hash="11" * 32,
            nonce="n",
            ts=1.0,
        )


def test_setup_unknown_suite_rejected() -> None:
    adapter = VdapAdapter()
    with pytest.raises(UnknownSuiteError):
        adapter.setup("does-not-exist", 1)


def test_constructor_validation() -> None:
    with pytest.raises(ValueError, match="clock_skew_seconds"):
        VdapAdapter(clock_skew_seconds=-1.0)
    with pytest.raises(ValueError, match="clock_skew_seconds"):
        VdapAdapter(clock_skew_seconds=math.nan)
    with pytest.raises(ValueError, match="proof_freshness_seconds"):
        VdapAdapter(proof_freshness_seconds=-0.1)
    with pytest.raises(ValueError, match="proof_freshness_seconds"):
        VdapAdapter(proof_freshness_seconds=math.inf)
    with pytest.raises(ValueError, match="max_replay_entries"):
        VdapAdapter(max_replay_entries=0)


def test_replay_cache_constructor_validation() -> None:
    with pytest.raises(ValueError, match="ttl_seconds"):
        ReplayCache(ttl_seconds=0, max_entries=1)
    with pytest.raises(ValueError, match="ttl_seconds"):
        ReplayCache(ttl_seconds=math.inf, max_entries=1)
    with pytest.raises(ValueError, match="max_entries"):
        ReplayCache(ttl_seconds=10, max_entries=0)


def test_setup_resets_state_and_aliases() -> None:
    adapter, clock = make_adapter("ed25519", 5)
    root = adapter.register_agent("root")
    alice = adapter.register_agent("alice")
    assert root.agent_id == adapter.register_agent("root").agent_id
    token = adapter.issue_root(root, root_scope(expires_at=2000, max_depth=2))
    assert token.suite == "ed25519"
    assert token.system == "vdap"
    assert token.chain_depth == 0
    assert token.token_id == "vdap-5-00000000"
    adapter.setup("mldsa44", 5)
    assert adapter._suite == "mldsa44"
    newest = adapter.register_agent("alice")
    assert newest.agent_id != alice.agent_id
    decision = adapter.invoke(alice, token, make_request("after-re-setup"))
    assert decision.reason_code == "suite_not_allowed"
    assert clock() == 1000.0


def test_register_agent_lookup_and_determinism() -> None:
    adapter, _ = make_adapter("ed25519", 9)
    first = adapter.register_agent("alice")
    second = adapter.register_agent("alice")
    assert first == second
    assert adapter._resolve_id(first.agent_id) == first.agent_id
    assert adapter._resolve_id("alice") == first.agent_id
    assert adapter._resolve_id("unknown") is None


def test_scope_fixture_defaults_are_sane() -> None:
    scope = root_scope()
    assert scope.resource == "org/**"
    assert scope.expires_at == 4600.0
    assert scope.max_depth == 8
    adapter, clock = make_adapter("ed25519", 2)
    root = adapter.register_agent("root")
    tok = adapter.issue_root(root, scope)
    req = Request(
        request_id="root-request",
        resource="org/x",
        action=Action.READ,
        args={"amount": 10, "region": "us"},
    )
    decision = adapter.invoke(root, tok, req)
    assert decision.allow is True
    assert clock() == 1000.0


def test_scope_model_still_constructible() -> None:
    scope = Scope(resource="a", actions=set())
    assert scope.max_depth is None
