"""A1 adapter behavior and every declared reason code."""

from __future__ import annotations

import json
from typing import Any

from contracts.enums import Action
from contracts.models import Request, Scope, Token

from delegbench.adapters.a1 import REASON_CODES, A1Adapter
from delegbench.adapters.a1.adapter import (
    _canonical_json,
    _chain_to_dict,
    _expiration_from_scope,
    _make_cert,
    _max_depth_field,
    _parse_chain,
    _public_bytes,
)

ROOT_SCOPE = Scope(
    resource="agents/**",
    actions={Action.READ, Action.WRITE},
    caveats={"max_amount": 100},
    max_depth=4,
)
ALICE_SCOPE = Scope(
    resource="agents/alice/**",
    actions={Action.READ},
    caveats={"max_amount": 50},
    max_depth=4,
)


def _req(
    *,
    request_id: str = "req-1",
    resource: str = "agents/alice/calendar",
    action: Action = Action.READ,
    amount: int = 25,
) -> Request:
    return Request(
        request_id=request_id,
        resource=resource,
        action=action,
        args={"amount": amount},
    )


def _setup(seed: int = 51) -> tuple[A1Adapter, Any, Any, Any]:
    adapter = A1Adapter()
    adapter.setup("ed25519", seed)
    root = adapter.register_agent("root")
    alice = adapter.register_agent("alice")
    bob = adapter.register_agent("bob")
    return adapter, root, alice, bob


def _chain(adapter: A1Adapter, root: Any, alice: Any) -> tuple[Token, Token]:
    root_tok = adapter.issue_root(root, ROOT_SCOPE)
    leaf = adapter.delegate(root, root_tok, alice, ALICE_SCOPE)
    return root_tok, leaf


def _tampered_token(adapter: A1Adapter, token: Token, mutate: Any) -> Token:
    data = json.loads(adapter.serialize(token).decode("utf-8"))
    mutate(data)
    return Token(
        system="a1",
        payload={"a1_chain": _canonical_json(data).decode("utf-8")},
    )


def test_allowed_and_out_of_scope() -> None:
    adapter, root, alice, _bob = _setup()
    _root_tok, leaf = _chain(adapter, root, alice)
    assert adapter.invoke(alice, leaf, _req()).reason_code == "allowed"
    other = A1Adapter()
    other.setup("ed25519", 52)
    oroot = other.register_agent("root")
    oalice = other.register_agent("alice")
    _oroot_tok, oleaf = _chain(other, oroot, oalice)
    assert (
        other.invoke(oalice, oleaf, _req(resource="agents/bob/calendar")).reason_code
        == "out_of_scope"
    )
    assert other.invoke(oalice, oleaf, _req(action=Action.WRITE)).reason_code == "out_of_scope"
    assert other.invoke(oalice, oleaf, _req(amount=60)).reason_code == "out_of_scope"


def test_not_setup_and_malformed_token() -> None:
    adapter = A1Adapter()
    assert (
        adapter.invoke(adapter.register_agent("nobody"), Token(system="a1"), _req()).reason_code
        == "not_setup"
    )
    adapter.setup("ed25519", 53)
    malformed = Token(system="a1", payload={"a1_chain": "{"})
    assert (
        adapter.invoke(adapter.register_agent("alice"), malformed, _req()).reason_code
        == "malformed_token"
    )


def test_invalid_signature() -> None:
    adapter, root, alice, _bob = _setup(54)
    _root_tok, leaf = _chain(adapter, root, alice)

    def _flip(data: dict[str, Any]) -> None:
        signature = str(data["certs"][-1]["signature"])
        data["certs"][-1]["signature"] = ("a" if signature[0] != "a" else "b") + signature[1:]

    tampered = _tampered_token(adapter, leaf, _flip)
    assert adapter.invoke(alice, tampered, _req()).reason_code == "invalid_signature"


def test_chain_binding_failed() -> None:
    adapter, root, alice, _bob = _setup(55)
    _root_tok, leaf = _chain(adapter, root, alice)
    tampered = _tampered_token(
        adapter,
        leaf,
        lambda data: data["certs"][0].__setitem__("delegator_pk", "00" * 32),
    )
    assert adapter.invoke(alice, tampered, _req()).reason_code == "chain_binding_failed"


def test_attenuation_failed() -> None:
    adapter, root, alice, _bob = _setup(56)
    root_tok = adapter.issue_root(root, ROOT_SCOPE)
    principal_pk, principal_scope, certs, _ = _parse_chain(
        adapter.serialize(root_tok).decode("utf-8")
    )
    widened = Scope(
        resource="**",
        actions={Action.READ, Action.WRITE},
        caveats={"max_amount": 100},
        max_depth=4,
    )
    child = _make_cert(
        version=1,
        delegator_key=adapter._key_for("root"),
        delegate_pk=_public_bytes(adapter._key_for("alice")),
        scope=widened,
        parent_scope_root=certs[0].scope_root,
        nonce=b"\x07" * 16,
        issued_at=0,
        expiration_unix=_expiration_from_scope(widened),
        max_depth=_max_depth_field(widened),
    )
    chain = _canonical_json(_chain_to_dict(principal_pk, principal_scope, [*certs, child])).decode(
        "utf-8"
    )
    token = Token(system="a1", payload={"a1_chain": chain})
    assert adapter.invoke(alice, token, _req()).reason_code == "attenuation_failed"


def test_depth_exceeded() -> None:
    adapter, root, alice, _bob = _setup(57)
    parent = Scope(resource="agents/**", actions={Action.READ}, caveats={}, max_depth=1)
    child = parent.model_copy(update={"max_depth": 0})
    root_tok = adapter.issue_root(root, parent)
    leaf = adapter.delegate(root, root_tok, alice, child)
    assert adapter.invoke(alice, leaf, _req(resource="agents/a/x")).reason_code == "depth_exceeded"


def test_expired() -> None:
    adapter, root, alice, _bob = _setup(58)
    parent = Scope(
        resource="agents/**",
        actions={Action.READ},
        caveats={},
        expires_at=100.0,
        max_depth=4,
    )
    child = parent.model_copy(update={"expires_at": 50.0})
    root_tok = adapter.issue_root(root, parent)
    leaf = adapter.delegate(root, root_tok, alice, child)
    adapter.clock = lambda: 50.0
    assert adapter.invoke(alice, leaf, _req(resource="agents/a/x")).reason_code == "expired"


def test_revoked() -> None:
    adapter, root, alice, _bob = _setup(59)
    root_tok, leaf = _chain(adapter, root, alice)
    adapter.revoke(root, root_tok)
    assert adapter.invoke(alice, leaf, _req()).reason_code == "revoked"


def test_replay_detected() -> None:
    adapter, root, alice, _bob = _setup(60)
    _root_tok, leaf = _chain(adapter, root, alice)
    request = _req()
    assert adapter.invoke(alice, leaf, request).allow is True
    assert adapter.invoke(alice, leaf, request).reason_code == "replay_detected"


def test_all_declared_reason_codes_are_exercised() -> None:
    assessed = {
        "allowed",
        "not_setup",
        "malformed_token",
        "invalid_signature",
        "chain_binding_failed",
        "attenuation_failed",
        "depth_exceeded",
        "expired",
        "revoked",
        "replay_detected",
        "out_of_scope",
    }
    assert assessed >= REASON_CODES
    assert assessed <= REASON_CODES
