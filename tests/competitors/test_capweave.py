"""CapWeave adapter behavior and every declared reason code."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from capweave import KeyPair
from capweave.crypto import canonical_json
from capweave.tokens import LINK_DOMAIN
from contracts.enums import Action
from contracts.models import Request, Scope, Token

from delegbench.adapters.capweave import REASON_CODES, CapWeaveAdapter
from delegbench.adapters.capweave.adapter import _decode_meta, _encode_meta, _Meta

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
BOB_SCOPE = Scope(
    resource="agents/alice/calendar",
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


def _setup(seed: int = 41) -> tuple[CapWeaveAdapter, Any, Any, Any]:
    adapter = CapWeaveAdapter()
    adapter.setup("ed25519", seed)
    root = adapter.register_agent("root")
    alice = adapter.register_agent("alice")
    bob = adapter.register_agent("bob")
    return adapter, root, alice, bob


def _root_token(adapter: CapWeaveAdapter, root: Any, scope: Scope = ROOT_SCOPE) -> Token:
    return adapter.issue_root(root, scope)


def _depth_one_chain(adapter: CapWeaveAdapter, root: Any, alice: Any) -> tuple[Token, Token]:
    root_tok = _root_token(adapter, root)
    return root_tok, adapter.delegate(root, root_tok, alice, ALICE_SCOPE)


def _rewire(
    adapter: CapWeaveAdapter,
    token: Token,
    mutate: Callable[[dict[str, Any]], None],
    holder_id: str | None = None,
) -> Token:
    wire = json.loads(adapter.serialize(token).decode("utf-8"))
    child = wire["links"][-1]
    mutate(child)
    if holder_id is not None:
        payload = {
            key: value for key, value in child.items() if key not in {"signature", "split_manifest"}
        }
        keypair: KeyPair = adapter._key_for(holder_id)
        child["signature"] = keypair.sign_canonical(LINK_DOMAIN, payload)
    wire_text = canonical_json(wire).decode("utf-8")
    return Token(system="capweave", payload={"capweave": wire_text})


def test_allowed_and_out_of_scope() -> None:
    adapter, root, alice, _bob = _setup()
    _root, leaf = _depth_one_chain(adapter, root, alice)
    allowed = adapter.invoke(alice, leaf, _req())
    assert allowed.allow is True
    assert allowed.reason_code == "allowed"
    assert (
        adapter.invoke(alice, leaf, _req(resource="agents/bob/calendar")).reason_code
        == "out_of_scope"
    )
    assert adapter.invoke(alice, leaf, _req(action=Action.WRITE)).reason_code == "out_of_scope"
    assert adapter.invoke(alice, leaf, _req(amount=100)).reason_code == "out_of_scope"


def test_not_setup_and_malformed_token() -> None:
    adapter = CapWeaveAdapter()
    unready = adapter.invoke(adapter.register_agent("nobody"), Token(system="capweave"), _req())
    assert unready.reason_code == "not_setup"
    adapter.setup("ed25519", 42)
    malformed = adapter.invoke(
        adapter.register_agent("nobody"),
        Token(system="capweave", payload={"capweave": "{"}),
        _req(),
    )
    assert malformed.reason_code == "malformed_token"


def test_invalid_signature() -> None:
    adapter, root, alice, _bob = _setup()
    _root_tok, leaf = _depth_one_chain(adapter, root, alice)
    tampered = _rewire(
        adapter,
        leaf,
        lambda child: child.__setitem__(
            "signature",
            ("A" if str(child["signature"])[0] != "A" else "B") + str(child["signature"])[1:],
        ),
    )
    decision = adapter.invoke(alice, tampered, _req())
    assert decision.reason_code == "invalid_signature"


def test_chain_binding_failed() -> None:
    adapter, root, alice, _bob = _setup()
    _root_tok, leaf = _depth_one_chain(adapter, root, alice)
    tampered = _rewire(
        adapter,
        leaf,
        lambda child: child.__setitem__("prev_link_digest", "0" * 64),
        holder_id="root",
    )
    assert adapter.invoke(alice, tampered, _req()).reason_code == "chain_binding_failed"


def test_attenuation_failed_from_widened_metadata() -> None:
    adapter, root, alice, bob = _setup()
    root_tok, leaf = _depth_one_chain(adapter, root, alice)
    del root_tok, bob
    widened = Scope(
        resource="**",
        actions={Action.READ, Action.WRITE},
        caveats={"max_amount": 100},
        max_depth=4,
    )

    def _widen(child: dict[str, Any]) -> None:
        meta = _decode_meta(str(child["node_id"]))
        child["node_id"] = _encode_meta(_Meta(jti=meta.jti, scope=widened))

    tampered = _rewire(adapter, leaf, _widen, holder_id="root")
    assert adapter.invoke(alice, tampered, _req()).reason_code == "attenuation_failed"


def test_depth_exceeded() -> None:
    adapter, root, alice, _bob = _setup(43)
    scope = Scope(
        resource="agents/**",
        actions={Action.READ},
        caveats={},
        max_depth=0,
    )
    root_tok = adapter.issue_root(root, scope)
    leaf = adapter.delegate(root, root_tok, alice, scope)
    assert adapter.invoke(alice, leaf, _req()).reason_code == "depth_exceeded"


def test_expired() -> None:
    adapter, root, alice, _bob = _setup(44)
    root_scope = Scope(
        resource="agents/**",
        actions={Action.READ},
        caveats={},
        expires_at=100.0,
        max_depth=4,
    )
    child_scope = root_scope.model_copy(update={"expires_at": 50.0})
    root_tok = adapter.issue_root(root, root_scope)
    leaf = adapter.delegate(root, root_tok, alice, child_scope)
    adapter.clock = lambda: 50.0
    assert adapter.invoke(alice, leaf, _req(resource="agents/a/x")).reason_code == "expired"


def test_revoked() -> None:
    adapter, root, alice, _bob = _setup(45)
    root_tok, leaf = _depth_one_chain(adapter, root, alice)
    adapter.revoke(root, root_tok)
    assert adapter.invoke(alice, leaf, _req()).reason_code == "revoked"


def test_pop_invalid() -> None:
    adapter, root, alice, bob = _setup(46)
    _root_tok, leaf = _depth_one_chain(adapter, root, alice)
    assert adapter.invoke(bob, leaf, _req()).reason_code == "pop_invalid"


def test_replay_detected() -> None:
    adapter, root, alice, _bob = _setup(47)
    _root_tok, leaf = _depth_one_chain(adapter, root, alice)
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
        "pop_invalid",
        "replay_detected",
        "out_of_scope",
    }
    assert assessed >= REASON_CODES
    assert assessed <= REASON_CODES
