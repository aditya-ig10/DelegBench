"""AIP reimplementation behavior and every declared reason code."""

from __future__ import annotations

from typing import Any

from contracts.enums import Action
from contracts.models import Request, Scope, Token

from delegbench.adapters.aip_reimpl import REASON_CODES, AipReimplAdapter
from delegbench.adapters.aip_reimpl._scope import scope_to_dict
from delegbench.adapters.aip_reimpl.adapter import (
    _decode_unverified,
    _sign_segment,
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


def _setup(seed: int = 61) -> tuple[AipReimplAdapter, Any, Any, Any]:
    adapter = AipReimplAdapter()
    adapter.setup("ed25519", seed)
    root = adapter.register_agent("root")
    alice = adapter.register_agent("alice")
    bob = adapter.register_agent("bob")
    return adapter, root, alice, bob


def _chain(adapter: AipReimplAdapter, root: Any, alice: Any) -> tuple[Token, Token]:
    root_tok = adapter.issue_root(root, ROOT_SCOPE)
    leaf = adapter.delegate(root, root_tok, alice, ALICE_SCOPE)
    return root_tok, leaf


def _segments(adapter: AipReimplAdapter, token: Token) -> list[str]:
    return adapter.serialize(token).decode("ascii").split("~")


def _token_for_segments(segments: list[str]) -> Token:
    return Token(system="aip_reimpl", payload={"aip_chain": "~".join(segments)})


def test_allowed_and_out_of_scope() -> None:
    adapter, root, alice, _bob = _setup()
    _root_tok, leaf = _chain(adapter, root, alice)
    assert adapter.invoke(alice, leaf, _req()).reason_code == "allowed"
    assert (
        adapter.invoke(alice, leaf, _req(resource="agents/bob/calendar")).reason_code
        == "out_of_scope"
    )
    assert adapter.invoke(alice, leaf, _req(action=Action.WRITE)).reason_code == "out_of_scope"
    assert adapter.invoke(alice, leaf, _req(amount=60)).reason_code == "out_of_scope"


def test_not_setup_and_malformed_token() -> None:
    adapter = AipReimplAdapter()
    assert (
        adapter.invoke(
            adapter.register_agent("nobody"), Token(system="aip_reimpl"), _req()
        ).reason_code
        == "not_setup"
    )
    adapter.setup("ed25519", 62)
    malformed = Token(system="aip_reimpl", payload={"aip_chain": "{"})
    assert (
        adapter.invoke(adapter.register_agent("alice"), malformed, _req()).reason_code
        == "malformed_token"
    )


def test_invalid_signature() -> None:
    adapter, root, alice, _bob = _setup(63)
    _root_tok, leaf = _chain(adapter, root, alice)
    segments = _segments(adapter, leaf)
    parts = segments[-1].split(".")
    signature = parts[2]
    parts[2] = ("A" if signature[0] != "A" else "B") + signature[1:]
    tampered = _token_for_segments([*segments[:-1], ".".join(parts)])
    assert adapter.invoke(alice, tampered, _req()).reason_code == "invalid_signature"


def test_chain_binding_failed() -> None:
    adapter, root, alice, _bob = _setup(64)
    _root_tok, leaf = _chain(adapter, root, alice)
    segments = _segments(adapter, leaf)
    claims: dict[str, Any] = _decode_unverified(segments[-1])
    claims["prev"] = "tampered-prev"
    tampered_segment = _sign_segment(claims, adapter._key_for("root"))
    tampered = _token_for_segments([*segments[:-1], tampered_segment])
    assert adapter.invoke(alice, tampered, _req()).reason_code == "chain_binding_failed"


def test_attenuation_failed() -> None:
    adapter, root, alice, _bob = _setup(65)
    _root_tok, leaf = _chain(adapter, root, alice)
    segments = _segments(adapter, leaf)
    claims: dict[str, Any] = _decode_unverified(segments[-1])
    widened = Scope(
        resource="**",
        actions={Action.READ, Action.WRITE},
        caveats={"max_amount": 100},
        max_depth=4,
    )
    claims["aip_bench"] = {"v": 1, "scope": scope_to_dict(widened)}
    tampered_segment = _sign_segment(claims, adapter._key_for("root"))
    tampered = _token_for_segments([*segments[:-1], tampered_segment])
    assert adapter.invoke(alice, tampered, _req()).reason_code == "attenuation_failed"


def test_depth_exceeded() -> None:
    adapter, root, alice, _bob = _setup(66)
    parent = Scope(resource="agents/**", actions={Action.READ}, caveats={}, max_depth=1)
    child = parent.model_copy(update={"max_depth": 0})
    root_tok = adapter.issue_root(root, parent)
    leaf = adapter.delegate(root, root_tok, alice, child)
    assert adapter.invoke(alice, leaf, _req(resource="agents/a/x")).reason_code == "depth_exceeded"


def test_expired() -> None:
    adapter, root, alice, _bob = _setup(67)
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


def test_revoke_is_documented_noop_and_does_not_deny() -> None:
    adapter, root, alice, _bob = _setup(68)
    root_tok, leaf = _chain(adapter, root, alice)
    adapter.revoke(root, root_tok)
    assert adapter.invoke(alice, leaf, _req()).reason_code == "allowed"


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
        "out_of_scope",
    }
    assert assessed >= REASON_CODES
    assert assessed <= REASON_CODES
