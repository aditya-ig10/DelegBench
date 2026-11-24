"""Verification pipeline tests: one focused test (or case table) per reason code."""

from __future__ import annotations

import base64
import copy
import math
from typing import Any, cast

import pytest
from contracts.enums import Action
from contracts.models import AgentHandle, Request, Scope, Token

from delegbench.adapters.vdap import VdapAdapter
from delegbench.adapters.vdap._codec import canonical_json
from tests.vdap.helpers import (
    Chain,
    FixedClock,
    build_chain,
    fresh_request,
    make_adapter,
    make_request,
    narrowed_scope,
    raw_links,
    raw_token,
    resign_link,
    root_scope,
    token_from_raw_links,
)


def _chain(
    depth: int = 1,
    *,
    seed: int = 101,
    root: Scope | None = None,
    **kwargs: Any,
) -> tuple[VdapAdapter, FixedClock, Chain]:
    adapter, clock = make_adapter("ed25519", seed, **kwargs)
    chain = build_chain(adapter, depth, suite_name="ed25519", clock=clock, root=root)
    return adapter, clock, chain


def _token(
    links: list[dict[str, Any]],
    *,
    system: str = "vdap",
    suite: str | None = "ed25519",
    payload: dict[str, Any] | None = None,
    drop: tuple[str, ...] = (),
) -> Token:
    body: dict[str, Any] = {"v": 1, "suite": "ed25519", "links": copy.deepcopy(links)}
    for key in drop:
        body.pop(key, None)
    if payload:
        body.update(payload)
    return Token(system=system, suite=suite, payload=body)


# ---------------------------------------------------------------- malformed tokens
def test_malformed_tokens_return_malformed_token() -> None:
    adapter, _, chain = _chain(1, seed=110)
    base = raw_links(adapter, chain.token(1))
    holder = chain.holder(1)
    req = fresh_request(chain, "malformed")
    cases: list[tuple[str, Token]] = []

    cases.append(("wrong system", _token(base, system="other")))

    cases.append(("payload v missing", _token(base, drop=("v",))))
    cases.append(("payload v bool", _token(base, payload={"v": True})))
    cases.append(("payload v wrong", _token(base, payload={"v": 2})))
    cases.append(("payload suite missing", _token(base, drop=("suite",))))
    cases.append(("payload suite empty", _token(base, payload={"suite": ""})))
    cases.append(("payload suite int", _token(base, payload={"suite": 7})))
    cases.append(("payload links missing", _token(base, drop=("links",))))
    cases.append(("payload links empty", _token(base, payload={"links": []})))
    cases.append(("payload links not list", _token(base, payload={"links": {"a": 1}})))
    cases.append(("link not dict", _token([base[0], cast(Any, 5)])))
    cases.append(("link scope not dict", _token(_with(base, 1, scope="bad"))))
    cases.append(("link scope incomplete", _token(_with(base, 1, scope={"resource": "x"}))))

    versions: list[Any] = [None, True, 2, "1"]
    for bad_version in versions:
        links = _with(base, 1, v=bad_version)
        cases.append((f"link v={bad_version!r}", _token(links)))

    for field_name in ("suite", "iss", "sub", "jti"):
        links = copy.deepcopy(base)
        links[1].pop(field_name, None)
        cases.append((f"missing {field_name}", _token(links)))
        links = copy.deepcopy(base)
        links[1][field_name] = ""
        cases.append((f"empty {field_name}", _token(links)))
        links = copy.deepcopy(base)
        links[1][field_name] = 3
        cases.append((f"nonstr {field_name}", _token(links)))

    for field_name in ("not_before",):
        for bad in (None, "1000", True, float("nan"), float("inf")):
            links = copy.deepcopy(base)
            links[1][field_name] = bad
            cases.append((f"{field_name}={bad!r}", _token(links)))

    for bad in ("2000", True, float("nan"), float("inf")):
        cases.append((f"exp={bad!r}", _token(_with(base, 1, exp=bad))))

    for field_name in ("depth",):
        for bad in (-1, 1.5, True, "1"):
            cases.append((f"{field_name}={bad!r}", _token(_with(base, 1, **{field_name: bad}))))

    for field_name in ("max_depth",):
        for bad in (-1, 1.5, True, "1"):
            cases.append((f"{field_name}={bad!r}", _token(_with(base, 1, **{field_name: bad}))))

    for bad in (5, True, ["x"]):
        cases.append((f"parent_hash={bad!r}", _token(_with(base, 1, parent_hash=bad))))

    for bad in (5, True):
        cases.append((f"aud={bad!r}", _token(_with(base, 1, aud=bad))))

    links = copy.deepcopy(base)
    links[1].pop("sig", None)
    cases.append(("sig missing", _token(links)))
    cases.append(("sig nonstr", _token(_with(base, 1, sig=12))))

    for label, token in cases:
        decision = adapter.invoke(holder, token, req)
        assert decision.allow is False, label
        assert decision.reason_code == "malformed_token", (label, decision)
        assert decision.trace == [
            "setup:ok",
            "token_parse:fail",
            "deny:malformed_token",
        ], label


def _with(
    links: list[dict[str, Any]],
    index: int,
    **changes: Any,
) -> list[dict[str, Any]]:
    modified = copy.deepcopy(links)
    modified[index].update(changes)
    return modified


# ------------------------------------------------------------------ suite allowlist
def test_suite_mismatch_between_token_and_active_gateway() -> None:
    ed_adapter, ed_clock, ed_chain = _chain(1, seed=111)
    hybrid = VdapAdapter(clock=FixedClock())
    hybrid.setup("hybrid-ed25519-mldsa65", 111)
    req = Request(
        request_id="suite-1",
        resource="org/alice/l1/x",
        action=Action.READ,
        args={"amount": 5, "region": "us"},
    )
    decision = hybrid.invoke(AgentHandle(agent_id="anyone"), ed_chain.token(1), req)
    assert decision.reason_code == "suite_not_allowed"
    assert decision.trace[-2:] == ["suite_allowed:fail", "deny:suite_not_allowed"]
    assert ed_adapter._suite == "ed25519"
    assert ed_clock() == 1000.0


def test_suite_mismatch_inside_link_or_envelope() -> None:
    adapter, _, chain = _chain(1, seed=112)
    holder = chain.holder(1)
    req = fresh_request(chain, "suite-link")
    links = raw_links(adapter, chain.token(1))
    links[1]["suite"] = "different-suite"
    decision = adapter.invoke(holder, _token(links), req)
    assert decision.reason_code == "suite_not_allowed"
    assert decision.trace[-2:] == ["suite_allowed:fail", "deny:suite_not_allowed"]

    bad_envelope = chain.token(1).model_copy(update={"suite": "different-suite"})
    decision2 = adapter.invoke(holder, bad_envelope, req)
    assert decision2.reason_code == "suite_not_allowed"


def test_allowed_suites_policy_rejects_active_suite() -> None:
    clock = FixedClock()
    adapter = VdapAdapter(clock=clock, allowed_suites=["mldsa65"])
    adapter.setup("ed25519", 113)
    chain = build_chain(adapter, 1, suite_name="ed25519", clock=clock)
    decision = adapter.invoke(chain.holder(1), chain.token(1), fresh_request(chain, "policy"))
    assert decision.reason_code == "suite_not_allowed"
    assert decision.trace[-2:] == ["suite_allowed:fail", "deny:suite_not_allowed"]


def test_unknown_allowed_suites_passed_through_frozenset() -> None:
    adapter = VdapAdapter(clock=FixedClock(), allowed_suites=("ed25519",))
    assert adapter._allowed_suites == frozenset({"ed25519"})


# -------------------------------------------------------------------- identity step
def test_identity_invalid_signature_and_encoding() -> None:
    adapter, _, chain = _chain(1, seed=114)
    holder = chain.holder(1)
    req = fresh_request(chain, "identity")
    links = raw_links(adapter, chain.token(1))
    wrong_sig = base64.b64encode(b"x" * 64).decode()
    decision = adapter.invoke(holder, _token(_with(links, 1, sig=wrong_sig)), req)
    assert decision.reason_code == "identity_invalid"
    assert decision.trace[-2:] == ["identity:fail", "deny:identity_invalid"]

    decision2 = adapter.invoke(holder, _token(_with(links, 1, sig="***")), req)
    assert decision2.reason_code == "identity_invalid"


def test_identity_unknown_issuer_or_missing_public_key() -> None:
    adapter, _, chain = _chain(1, seed=115)
    holder = chain.holder(1)
    req = fresh_request(chain, "identity-issuer")
    links = raw_links(adapter, chain.token(1))
    decision = adapter.invoke(holder, _token(_with(links, 1, iss="ghost-issuer")), req)
    assert decision.reason_code == "identity_invalid"

    root_id = chain.root_agent.agent_id
    del adapter._public_keys[root_id]
    decision2 = adapter.invoke(
        chain.holder(0),
        chain.root_token,
        make_request(
            "identity-missing-key",
            resource="org/root-item",
            args={"amount": 1, "region": "us"},
        ),
    )
    assert decision2.reason_code == "identity_invalid"


def test_identity_continuity_failure() -> None:
    adapter, _, chain = _chain(2, seed=116)
    bob = adapter.register_agent("bob")
    links = raw_links(adapter, chain.token(2))
    # Re-sign leaf link under a real key but with a broken issuer/subject link.
    broken = resign_link(adapter, links[2], bob.agent_id, iss=bob.agent_id)
    links[2] = broken
    decision = adapter.invoke(chain.holder(2), _token(links), fresh_request(chain, "continuity"))
    assert decision.reason_code == "identity_invalid"
    assert decision.trace[-2:] == ["identity:fail", "deny:identity_invalid"]


def test_identity_root_issuer_must_equal_subject() -> None:
    adapter, _, chain = _chain(1, seed=117)
    root_link = raw_links(adapter, chain.root_token)[0]
    forged_root = resign_link(
        adapter,
        root_link,
        chain.root_agent.agent_id,
        sub=chain.holder(1).agent_id,
    )
    tok = token_from_raw_links(adapter, [forged_root])
    decision = adapter.invoke(chain.root_agent, tok, make_request("root-self"))
    assert decision.reason_code == "identity_invalid"


def test_identity_root_must_be_registered_authority() -> None:
    adapter1, _, chain1 = _chain(1, seed=118)
    adapter2 = VdapAdapter(clock=FixedClock())
    adapter2.setup("ed25519", 118)
    adapter2.register_agent("root")
    adapter2.register_agent("agent-1")
    decision = adapter2.invoke(
        chain1.holder(1),
        chain1.token(1),
        fresh_request(chain1, "not-root-authority"),
    )
    assert decision.reason_code == "identity_invalid"
    assert adapter1 is not adapter2


# ------------------------------------------------------------- chain binding step
def test_chain_binding_rejects_root_parent_hash() -> None:
    adapter, _, chain = _chain(1, seed=119)
    root_link = raw_links(adapter, chain.root_token)[0]
    forged = resign_link(
        adapter,
        root_link,
        chain.root_agent.agent_id,
        parent_hash="ab" * 32,
    )
    tok = token_from_raw_links(adapter, [forged])
    decision = adapter.invoke(chain.root_agent, tok, make_request("root-parent"))
    assert decision.reason_code == "chain_binding_failed"
    assert decision.trace[-2:] == ["chain_binding:fail", "deny:chain_binding_failed"]


def test_chain_binding_rejects_bad_parent_hash_on_child_and_descendant() -> None:
    adapter, _, chain = _chain(2, seed=120)
    links = raw_links(adapter, chain.token(2))
    root_id = chain.root_agent.agent_id
    links[1] = resign_link(adapter, links[1], root_id, parent_hash="00" * 32)
    decision = adapter.invoke(chain.holder(1), _token(links[:2]), fresh_request(chain, "bind-1"))
    assert decision.reason_code == "chain_binding_failed"

    links2 = raw_links(adapter, chain.token(2))
    links2[2] = resign_link(
        adapter,
        links2[2],
        chain.holder(1).agent_id,
        parent_hash="11" * 32,
    )
    decision2 = adapter.invoke(chain.holder(2), _token(links2), fresh_request(chain, "bind-2"))
    assert decision2.reason_code == "chain_binding_failed"


# ----------------------------------------------------------------- attenuation step
def _delegation_setup(
    seed: int,
    *,
    root_actions: set[Action] | None = None,
    max_depth: int | None = 4,
) -> tuple[VdapAdapter, FixedClock, AgentHandle, AgentHandle, Token, Scope]:
    adapter, clock = make_adapter("ed25519", seed)
    root = adapter.register_agent("root")
    alice = adapter.register_agent("alice")
    actions = {Action.READ, Action.WRITE} if root_actions is None else root_actions
    root_scope_value = Scope(
        resource="org/**",
        actions=actions,
        caveats={"max_amount": 100, "min_amount": 10, "region": "us", "exact_tag": "v1"},
        expires_at=2000.0,
        max_depth=max_depth,
    )
    root_token = adapter.issue_root(root, root_scope_value)
    return adapter, clock, root, alice, root_token, root_scope_value


def _narrow_child(root_scope_value: Scope) -> Scope:
    return Scope(
        resource="org/alice/**",
        actions={Action.READ} & root_scope_value.actions,
        caveats={"max_amount": 50, "min_amount": 20, "region": "us", "exact_tag": "v1"},
        expires_at=1900.0,
        max_depth=root_scope_value.max_depth,
    )


@pytest.mark.parametrize(
    ("label", "scope_update"),
    [
        ("widen action", {"actions": {Action.READ, Action.WRITE, Action.DELETE}}),
        ("widen resource", {"resource": "**"}),
        ("disjoint resource", {"resource": "public/**"}),
        (
            "relax max caveat",
            {
                "caveats": {
                    "max_amount": 200,
                    "min_amount": 20,
                    "region": "us",
                    "exact_tag": "v1",
                }
            },
        ),
        (
            "relax min caveat",
            {
                "caveats": {
                    "max_amount": 50,
                    "min_amount": 5,
                    "region": "us",
                    "exact_tag": "v1",
                }
            },
        ),
        (
            "change exact caveat",
            {
                "caveats": {
                    "max_amount": 50,
                    "min_amount": 20,
                    "region": "us",
                    "exact_tag": "v2",
                }
            },
        ),
        (
            "drop caveat",
            {
                "caveats": {
                    "max_amount": 50,
                    "min_amount": 20,
                    "region": "us",
                }
            },
        ),
        ("later expiry", {"expires_at": 2100.0}),
        ("remove expiry", {"expires_at": None}),
        ("raise max depth", {"max_depth": 9}),
    ],
)
def test_attenuation_rejects_wider_child_link(label: str, scope_update: dict[str, Any]) -> None:
    adapter, _, root, alice, root_token, root_scope_value = _delegation_setup(121)
    child = _narrow_child(root_scope_value).model_copy(update=scope_update)
    tok = adapter.delegate(root, root_token, alice, child)
    decision = adapter.invoke(
        alice,
        tok,
        make_request(
            "att-" + label.replace(" ", "-"),
            resource="org/alice/file",
            args={"amount": 25, "region": "us", "exact_tag": "v1"},
        ),
    )
    assert decision.allow is False, label
    assert decision.reason_code == "attenuation_failed", (label, decision)
    assert decision.trace[-2:] == ["attenuation:fail", "deny:attenuation_failed"]


def test_attenuation_accepts_narrower_child() -> None:
    adapter, _, root, alice, root_token, root_scope_value = _delegation_setup(122)
    tok = adapter.delegate(root, root_token, alice, _narrow_child(root_scope_value))
    decision = adapter.invoke(
        alice,
        tok,
        make_request(
            "att-narrow",
            resource="org/alice/file",
            args={"amount": 25, "region": "us", "exact_tag": "v1"},
        ),
    )
    assert decision.allow is True, decision
    assert decision.trace[-1] == "allowed"


def test_attenuation_depth_cap_and_loop_and_duplicate_jti() -> None:
    # Depth cap: root allows only depth 0, so a depth-1 link fails depth check.
    adapter, _, root, alice, root_token, _ = _delegation_setup(123, max_depth=0)
    tok = adapter.delegate(root, root_token, alice, root_scope_value_from(root_token, adapter))
    decision = adapter.invoke(
        alice,
        tok,
        make_request(
            "depth-cap",
            resource="org/alice/file",
            args={"amount": 25, "region": "us", "exact_tag": "v1"},
        ),
    )
    assert decision.reason_code == "attenuation_failed"

    # Loop: alice delegates back to root (subject repeats root link subject).
    adapter2, clock2, chain = _chain(1, seed=124)
    child_back = narrowed_scope(1, chain.scopes[1])
    loop_token = adapter2.delegate(chain.holder(1), chain.token(1), chain.root_agent, child_back)
    decision_loop = adapter2.invoke(
        chain.root_agent,
        loop_token,
        fresh_request(chain, "loop"),
    )
    assert decision_loop.reason_code == "attenuation_failed"
    assert decision_loop.trace[-2:] == ["attenuation:fail", "deny:attenuation_failed"]
    assert clock2() == 1000.0

    # Duplicate jti: re-sign the child link with the existing parent jti.
    adapter3, _, chain3 = _chain(2, seed=125)
    links = raw_links(adapter3, chain3.token(2))
    dup = resign_link(
        adapter3,
        links[2],
        chain3.holder(1).agent_id,
        jti=links[1]["jti"],
    )
    links[2] = dup
    decision_dup = adapter3.invoke(
        chain3.holder(2),
        _token(links),
        fresh_request(chain3, "dup-jti"),
    )
    assert decision_dup.reason_code == "attenuation_failed"


def root_scope_value_from(tok: Token, adapter: VdapAdapter) -> Scope:
    raw = raw_links(adapter, tok)
    scope_raw = raw[-1]["scope"]
    return Scope.model_validate(scope_raw)


def test_attenuation_rejects_link_field_scope_mismatch() -> None:
    adapter, _, chain = _chain(1, seed=126)
    root_id = chain.root_agent.agent_id
    base = raw_links(adapter, chain.token(1))
    req = fresh_request(chain, "mismatch")

    exp_mismatch = resign_link(adapter, base[1], root_id, exp=1234.0)
    decision = adapter.invoke(
        chain.holder(1),
        _token([base[0], exp_mismatch]),
        req,
    )
    assert decision.reason_code == "attenuation_failed"
    assert decision.trace[-2:] == ["attenuation:fail", "deny:attenuation_failed"]

    depth_mismatch = resign_link(adapter, base[1], root_id, depth=3)
    decision2 = adapter.invoke(
        chain.holder(1),
        _token([base[0], depth_mismatch]),
        req,
    )
    assert decision2.reason_code == "attenuation_failed"

    max_depth_mismatch = resign_link(adapter, base[1], root_id, max_depth=99)
    decision3 = adapter.invoke(
        chain.holder(1),
        _token([base[0], max_depth_mismatch]),
        req,
    )
    assert decision3.reason_code == "attenuation_failed"


# -------------------------------------------------------------------- temporal step
def test_temporal_expiry_boundaries_and_clock_skew() -> None:
    root = root_scope(expires_at=2000.0, max_depth=4)
    adapter, clock, chain = _chain(1, seed=127, root=root)
    # Narrowed leaf expires 60s before root: 1940.0.
    clock.set(1940.4)
    decision = adapter.invoke(chain.holder(1), chain.token(1), fresh_request(chain, "t-ok-edge"))
    assert decision.allow is True, decision
    clock.set(1940.6)
    later = adapter.invoke(chain.holder(1), chain.token(1), fresh_request(chain, "t-late"))
    assert later.reason_code == "temporal_invalid"
    assert later.trace[-2:] == ["temporal:fail", "deny:temporal_invalid"]

    clock.set(999.6)
    early_edge = adapter.invoke(chain.holder(1), chain.token(1), fresh_request(chain, "t-early-ok"))
    assert early_edge.allow is True, early_edge
    clock.set(999.0)
    too_early = adapter.invoke(chain.holder(1), chain.token(1), fresh_request(chain, "t-early"))
    assert too_early.reason_code == "temporal_invalid"


def test_temporal_rejects_non_finite_now_and_link_times() -> None:
    from dataclasses import replace

    adapter, _, chain = _chain(1, seed=128)
    holder = chain.holder(1)
    tok = chain.token(1)
    req = fresh_request(chain, "t-nan")
    for bad_now in (math.nan, math.inf, -math.inf):
        decision = adapter.invoke_with_proof(holder, tok, req, None, now=bad_now)
        assert decision.reason_code == "temporal_invalid"
    parsed = adapter._parse_token(tok)
    assert adapter._check_temporal(parsed, math.nan) is False
    # Canonical signatures reject non-finite times; exercise the check directly.
    nan_link = replace(parsed.links[1], not_before=math.nan)
    weird = replace(parsed, links=(parsed.links[0], nan_link))
    assert adapter._check_temporal(weird, 1000.0) is False
    inf_link = replace(parsed.links[1], exp=math.inf)
    weird2 = replace(parsed, links=(parsed.links[0], inf_link))
    assert adapter._check_temporal(weird2, 1000.0) is False


# ------------------------------------------------------------------------- POP step
def test_pop_rejects_wrong_holder_and_wrong_signer() -> None:
    adapter, _, chain = _chain(1, seed=129)
    tok = chain.token(1)
    req = fresh_request(chain, "pop-holder")
    decision = adapter.invoke(chain.root_agent, tok, req)
    assert decision.reason_code == "pop_invalid"
    assert decision.trace[-2:] == ["pop:fail", "deny:pop_invalid"]

    decision_unknown = adapter.invoke(AgentHandle(agent_id="nobody"), tok, req)
    assert decision_unknown.reason_code == "pop_invalid"

    root_proof = adapter.make_invocation_proof(chain.root_agent, tok, req)
    decision_key = adapter.invoke_with_proof(chain.holder(1), tok, req, root_proof)
    assert decision_key.reason_code == "pop_invalid"


def test_pop_rejects_mismatched_proof_fields() -> None:
    adapter, _, chain = _chain(1, seed=130)
    tok = chain.token(1)
    req = fresh_request(chain, "pop-fields")
    holder = chain.holder(1)
    parsed = adapter._parse_token(tok)
    token_digest = adapter._token_digest(parsed.links)
    args_hash = adapter._args_hash(req.args)
    ts = 1000.0

    def proof(**overrides: Any) -> dict[str, Any]:
        fields: dict[str, Any] = {
            "token_digest": token_digest,
            "method": req.action.value,
            "resource": req.resource,
            "args_hash": args_hash,
            "nonce": "nonce-1",
            "ts": ts,
        }
        fields.update(overrides)
        return adapter.build_invocation_proof(holder, **fields)

    cases = [
        ("token digest", proof(token_digest="00" * 32)),
        ("method", proof(method="write")),
        ("resource", proof(resource="org/other")),
        ("args hash", proof(args_hash="deadbeef")),
        ("bad signature", {**proof(), "signature": "***"}),
        (
            "wrong signature bytes",
            {
                **proof(),
                "signature": base64.b64encode(b"x").decode(),
            },
        ),
        ("missing fields", {"token_digest": token_digest}),
        ("nan ts", {**proof(), "ts": math.nan}),
        ("empty nonce", {**proof(), "nonce": ""}),
        ("nonstring field", {**proof(), "method": 3}),
    ]
    for label, candidate in cases:
        decision = adapter.invoke_with_proof(holder, tok, req, candidate)
        assert decision.reason_code == "pop_invalid", (label, decision)
        assert decision.trace[-2:] == ["pop:fail", "deny:pop_invalid"], label

    non_mapping = cast(Any, [1, 2])
    decision = adapter.invoke_with_proof(holder, tok, req, non_mapping)
    assert decision.reason_code == "pop_invalid"


def test_pop_rejects_args_that_cannot_be_canonicalized() -> None:
    adapter, _, chain = _chain(1, seed=131)
    tok = chain.token(1)
    req = Request(
        request_id="bad-args",
        resource="org/alice/l1/file",
        action=Action.READ,
        args={"amount": math.nan, "region": "us"},
    )
    decision = adapter.invoke(chain.holder(1), tok, req)
    assert decision.reason_code == "pop_invalid"


def test_build_proof_validation_errors() -> None:
    adapter, _, chain = _chain(1, seed=132)
    holder = chain.holder(1)
    with pytest.raises(ValueError, match="unknown proof signer"):
        adapter.build_invocation_proof(
            AgentHandle(agent_id="ghost"),
            token_digest="00",
            method="read",
            resource="org/x",
            args_hash="11",
            nonce="n",
            ts=1.0,
        )
    with pytest.raises(ValueError, match="fields must be strings"):
        adapter.build_invocation_proof(
            holder,
            token_digest=cast(Any, 1),
            method="read",
            resource="org/x",
            args_hash="11",
            nonce="n",
            ts=1.0,
        )
    with pytest.raises(ValueError, match="nonce"):
        adapter.build_invocation_proof(
            holder,
            token_digest="00",
            method="read",
            resource="org/x",
            args_hash="11",
            nonce="",
            ts=1.0,
        )
    with pytest.raises(ValueError, match="timestamp"):
        adapter.build_invocation_proof(
            holder,
            token_digest="00",
            method="read",
            resource="org/x",
            args_hash="11",
            nonce="n",
            ts=math.nan,
        )
    with pytest.raises(ValueError, match="unknown proof holder"):
        adapter.make_invocation_proof(
            AgentHandle(agent_id="ghost"),
            chain.token(1),
            fresh_request(chain, "ghost-proof"),
        )
    with pytest.raises(ValueError, match="unknown signer"):
        adapter._sign_link("missing-signer", {"v": 1})


def test_pop_none_override_uses_default_valid_proof() -> None:
    adapter, _, chain = _chain(1, seed=133)
    decision = adapter.invoke_with_proof(
        chain.holder(1),
        chain.token(1),
        fresh_request(chain, "pop-default"),
        None,
    )
    assert decision.allow is True, decision


# ------------------------------------------------------------------- proof freshness
def test_proof_staleness_boundaries_and_counterfactual_time() -> None:
    adapter, _, chain = _chain(1, seed=134)
    tok = chain.token(1)
    holder = chain.holder(1)

    old_req = fresh_request(chain, "stale-old")
    old = adapter.make_invocation_proof(holder, tok, old_req, nonce="old", ts=990.0)
    decision_old = adapter.invoke_with_proof(holder, tok, old_req, old)
    assert decision_old.reason_code == "proof_stale"
    assert decision_old.trace[-2:] == ["replay:fail", "deny:proof_stale"]

    future_req = fresh_request(chain, "stale-future")
    future = adapter.make_invocation_proof(holder, tok, future_req, nonce="future", ts=1002.0)
    decision_future = adapter.invoke_with_proof(holder, tok, future_req, future)
    assert decision_future.reason_code == "proof_stale"

    edge_req = fresh_request(chain, "stale-edge-ok")
    edge = adapter.make_invocation_proof(holder, tok, edge_req, nonce="edge", ts=994.5)
    decision_edge = adapter.invoke_with_proof(holder, tok, edge_req, edge)
    assert decision_edge.allow is True, decision_edge

    too_old_req = fresh_request(chain, "stale-edge-bad")
    too_old = adapter.make_invocation_proof(holder, tok, too_old_req, nonce="too-old", ts=994.4)
    assert adapter.invoke_with_proof(holder, tok, too_old_req, too_old).reason_code == (
        "proof_stale"
    )

    slight_future_req = fresh_request(chain, "stale-future-edge")
    slight = adapter.make_invocation_proof(
        holder, tok, slight_future_req, nonce="slight", ts=1000.4
    )
    assert adapter.invoke_with_proof(holder, tok, slight_future_req, slight).allow is True


# -------------------------------------------------------------------------- replay
def test_replay_same_request_and_same_request_id_cross_resource() -> None:
    adapter, _, chain = _chain(1, seed=135)
    tok = chain.token(1)
    holder = chain.holder(1)
    req = fresh_request(chain, "replay")
    first = adapter.invoke(holder, tok, req)
    assert first.allow is True
    second = adapter.invoke(holder, tok, req)
    assert second.reason_code == "replay_detected"
    assert second.trace[-2:] == ["replay:fail", "deny:replay_detected"]

    other_req = Request(
        request_id=req.request_id,
        resource="org/alice/l1/other",
        action=Action.READ,
        args={"amount": 5, "region": "us"},
    )
    third = adapter.invoke(holder, tok, other_req)
    assert third.reason_code == "replay_detected"

    fresh = fresh_request(chain, "replay-unique")
    assert adapter.invoke(holder, tok, fresh).allow is True


def test_replay_custom_nonce_reuse_across_requests() -> None:
    adapter, _, chain = _chain(1, seed=136)
    tok = chain.token(1)
    holder = chain.holder(1)
    req_a = fresh_request(chain, "nonce-a")
    req_b = fresh_request(chain, "nonce-b")
    proof_a = adapter.make_invocation_proof(holder, tok, req_a, nonce="fixed-nonce")
    proof_b = adapter.make_invocation_proof(holder, tok, req_b, nonce="fixed-nonce")
    assert adapter.invoke_with_proof(holder, tok, req_a, proof_a).allow is True
    decision = adapter.invoke_with_proof(holder, tok, req_b, proof_b)
    assert decision.reason_code == "replay_detected"

    proof_c = adapter.make_invocation_proof(holder, tok, req_b, nonce="other-nonce")
    assert adapter.invoke_with_proof(holder, tok, req_b, proof_c).allow is True


def test_replay_cache_is_bounded_and_evicts_oldest() -> None:
    adapter, _, chain = _chain(1, seed=137, max_replay_entries=2)
    tok = chain.token(1)
    holder = chain.holder(1)
    req1 = fresh_request(chain, "bounded-1")
    req2 = fresh_request(chain, "bounded-2")
    req3 = fresh_request(chain, "bounded-3")
    assert adapter.invoke(holder, tok, req1).allow is True
    assert adapter.invoke(holder, tok, req2).allow is True
    assert adapter.replay_cache_size == 2
    assert adapter.invoke(holder, tok, req3).allow is True
    assert adapter.replay_cache_size == 2
    # req1's nonce was evicted as oldest, so it is accepted again.
    assert adapter.invoke(holder, tok, req1).allow is True
    assert adapter.replay_cache_size == 2


def test_replay_nonce_ttl_expires_and_allows_again() -> None:
    adapter, clock, chain = _chain(1, seed=138, nonce_ttl_seconds=1.0)
    tok = chain.token(1)
    holder = chain.holder(1)
    req = fresh_request(chain, "ttl")
    assert adapter.invoke(holder, tok, req).allow is True
    clock.set(1001.1)
    decision = adapter.invoke(holder, tok, req)
    assert decision.allow is True, decision
    assert adapter.replay_cache_size == 1


# ---------------------------------------------------------------------- revocation
def test_revoking_root_link_revokes_whole_chain() -> None:
    adapter, _, chain = _chain(2, seed=139)
    adapter.revoke(chain.root_agent, chain.root_token)
    for depth in (1, 2):
        decision = adapter.invoke(
            chain.holder(depth),
            chain.token(depth),
            fresh_request(chain, f"revoked-root-{depth}"),
        )
        assert decision.reason_code == "revoked"
        assert decision.trace[-2:] == ["revocation:fail", "deny:revoked"]


def test_revoking_intermediate_link_revokes_descendants() -> None:
    adapter, _, chain = _chain(2, seed=140)
    adapter.revoke(chain.root_agent, chain.token(1))
    decision = adapter.invoke(
        chain.holder(2),
        chain.token(2),
        fresh_request(chain, "revoked-parent"),
    )
    assert decision.reason_code == "revoked"
    # A different chain not containing the revoked link still works.
    other_adapter, _, other_chain = _chain(1, seed=141)
    assert (
        other_adapter.invoke(
            other_chain.holder(1),
            other_chain.token(1),
            fresh_request(other_chain, "other-chain"),
        ).allow
        is True
    )


def test_revoking_leaf_jti_and_authority_ids_and_strings() -> None:
    adapter, _, chain = _chain(2, seed=142)
    leaf_jti = chain.token(2).token_id
    assert isinstance(leaf_jti, str)
    adapter.revoke(chain.root_agent, leaf_jti)
    decision = adapter.invoke(chain.holder(2), chain.token(2), fresh_request(chain, "leaf-jti"))
    assert decision.reason_code == "revoked"

    adapter2, _, chain2 = _chain(2, seed=143)
    alice_id = chain2.holder(1).agent_id
    adapter2.revoke(chain2.root_agent, alice_id)
    decision2 = adapter2.invoke(
        chain2.holder(2),
        chain2.token(2),
        fresh_request(chain2, "issuer-id"),
    )
    assert decision2.reason_code == "revoked"

    adapter3, _, chain3 = _chain(2, seed=144)
    assert chain3.token(2).token_id is not None
    adapter3.revoke(chain3.holder(1), chain3.token(2).token_id)
    decision3 = adapter3.invoke(
        chain3.holder(2),
        chain3.token(2),
        fresh_request(chain3, "issued-by-string"),
    )
    assert decision3.reason_code == "revoked"


def test_holder_can_revoke_own_leaf_and_unauthorized_is_rejected() -> None:
    adapter, _, chain = _chain(2, seed=145)
    alice = chain.holder(1)
    bob = adapter.register_agent("bob")
    # alice may revoke the leaf held by her (leaf.sub == alice) on token 1.
    adapter.revoke(alice, chain.token(1))
    decision = adapter.invoke(
        chain.holder(2),
        chain.token(2),
        fresh_request(chain, "holder-revoke"),
    )
    assert decision.reason_code == "revoked"

    adapter2, _, chain2 = _chain(2, seed=146)
    bob2 = adapter2.register_agent("bob")
    with pytest.raises(PermissionError, match="may not revoke"):
        adapter2.revoke(bob2, chain2.token(2))
    with pytest.raises(PermissionError, match="may not revoke"):
        adapter2.revoke(bob2, "some-other-target")
    bogus = AgentHandle(agent_id="not-registered")
    with pytest.raises(PermissionError, match="not a registered"):
        adapter2.revoke(bogus, chain2.token(2))
    assert bob != bob2


def test_revoke_malformed_token_target() -> None:
    adapter, _, chain = _chain(1, seed=147)
    with pytest.raises(ValueError, match="malformed revocation target"):
        adapter.revoke(chain.root_agent, Token(system="vdap", suite="ed25519", payload={}))


def test_revocation_string_target_falls_back_to_raw_string_for_root() -> None:
    adapter, _, chain = _chain(1, seed=148)
    adapter.revoke(chain.root_agent, "external-target-id")
    assert adapter._revocations[-1]["target"] == "external-target-id"
    assert adapter._revocation_epoch == 1
    assert (
        adapter.invoke(
            chain.holder(1),
            chain.token(1),
            fresh_request(chain, "external-target-allowed"),
        ).allow
        is True
    )


def test_tampered_or_malformed_revocation_records_are_ignored() -> None:
    adapter, _, chain = _chain(1, seed=149)
    valid_like = {
        "v": 1,
        "epoch": 0,
        "suite": "ed25519",
        "authority": chain.root_agent.agent_id,
        "target": chain.token(1).token_id,
        "signature": base64.b64encode(b"x" * 64).decode(),
    }
    malformed: list[dict[str, Any]] = [
        {**valid_like, "v": 2},
        {**valid_like, "v": True},
        {**valid_like, "epoch": -1},
        {**valid_like, "epoch": True},
        {**valid_like, "suite": "mldsa65"},
        {**valid_like, "authority": 5},
        {**valid_like, "target": 5},
        {**valid_like, "signature": 5},
        {**valid_like, "authority": "ghost-authority"},
        {**valid_like, "signature": "***"},
    ]
    for record in malformed:
        adapter._revocations.append(cast(Any, record))
    decision = adapter.invoke(
        chain.holder(1),
        chain.token(1),
        fresh_request(chain, "tampered-rev"),
    )
    assert decision.allow is True, decision

    adapter.revoke(chain.root_agent, chain.token(1))
    adapter._revocations[-1]["target"] = "unrelated"
    decision2 = adapter.invoke(
        chain.holder(1),
        chain.token(1),
        fresh_request(chain, "post-tamper"),
    )
    assert decision2.allow is True, decision2


# ------------------------------------------------------------------- authorization
def test_authorization_denials_are_out_of_scope_and_do_not_consume_nonce() -> None:
    adapter, _, chain = _chain(1, seed=150)
    tok = chain.token(1)
    holder = chain.holder(1)
    req_id = "deny-auth"
    cases = [
        Request(
            request_id=req_id,
            resource="elsewhere/file",
            action=Action.READ,
            args={"amount": 5, "region": "us"},
        ),
        Request(
            request_id=req_id,
            resource="org/alice/l1/file",
            action=Action.WRITE,
            args={"amount": 5, "region": "us"},
        ),
        Request(
            request_id=req_id,
            resource="org/alice/l1/file",
            action=Action.READ,
            args={"amount": 1000, "region": "us"},
        ),
        Request(
            request_id=req_id,
            resource="org/alice/l1/file",
            action=Action.READ,
            args={"amount": 5},
        ),
        Request(
            request_id=req_id,
            resource="org/alice/l1/file",
            action=Action.READ,
            args={"amount": 5, "region": "eu"},
        ),
    ]
    for req in cases:
        decision = adapter.invoke(holder, tok, req)
        assert decision.reason_code == "out_of_scope"
        assert decision.trace[-2:] == ["authorization:fail", "deny:out_of_scope"]

    good = Request(
        request_id=req_id,
        resource="org/alice/l1/file",
        action=Action.READ,
        args={"amount": 5, "region": "us"},
    )
    decision = adapter.invoke(holder, tok, good)
    assert decision.allow is True, decision
    assert decision.trace[-1] == "allowed"


def test_audience_mismatch_and_missing_audience() -> None:
    adapter, _, chain = _chain(1, seed=151)
    tok = chain.token(1)
    holder = chain.holder(1)
    wrong = fresh_request(chain, "aud-wrong", audience="other-service")
    decision = adapter.invoke(holder, tok, wrong)
    assert decision.reason_code == "audience_mismatch"
    assert decision.trace[-2:] == ["authorization:fail", "deny:audience_mismatch"]

    right = fresh_request(chain, "aud-right", audience="gateway")
    assert adapter.invoke(holder, tok, right).allow is True
    no_aud = fresh_request(chain, "aud-none", audience=None)
    assert adapter.invoke(holder, tok, no_aud).allow is True

    # Token leaf with aud=None rejects any explicit audience.
    root_token = chain.root_token
    root_link = raw_links(adapter, root_token)[0]
    no_aud_link = resign_link(adapter, root_link, chain.root_agent.agent_id, aud=None)
    no_aud_token = token_from_raw_links(adapter, [no_aud_link])
    req = make_request(
        "aud-token-none",
        resource="org/item",
        args={"amount": 5, "region": "us"},
        audience="gateway",
    )
    decision2 = adapter.invoke(chain.root_agent, no_aud_token, req)
    assert decision2.reason_code == "audience_mismatch"


def test_allowed_request_reaches_full_trace_with_custom_audience() -> None:
    clock = FixedClock()
    adapter = VdapAdapter(clock=clock, audience="svc")
    adapter.setup("ed25519", 152)
    chain = build_chain(adapter, 1, suite_name="ed25519", clock=clock)
    req = fresh_request(chain, "custom-aud", audience="svc")
    decision = adapter.invoke(chain.holder(1), chain.token(1), req)
    assert decision.allow is True, decision
    assert decision.trace[0] == "setup:ok"
    assert decision.trace[-1] == "allowed"


def test_adapter_private_parse_proof_and_args_hash_paths() -> None:
    adapter, _, _chain_unused = _chain(1, seed=153)
    assert adapter._parse_proof(cast(Any, {"ts": math.nan})) is None
    assert adapter._args_hash({"a": 1}) == adapter._args_hash({"a": 1})


def test_root_token_invocation_with_empty_chain_depth() -> None:
    adapter, _, chain = _chain(1, seed=154)
    req = make_request(
        "root-ok",
        resource="org/root-file",
        args={"amount": 50, "region": "us"},
    )
    decision = adapter.invoke(chain.root_agent, chain.root_token, req)
    assert decision.allow is True, decision
    assert chain.root_token.chain_depth == 0


def test_delegate_requires_holder_and_parent_token_validity() -> None:
    adapter, _, chain = _chain(1, seed=155)
    alice = chain.holder(1)
    bob = adapter.register_agent("bob")
    scope = narrowed_scope(1, chain.scopes[1])
    with pytest.raises(ValueError, match="leaf subject"):
        adapter.delegate(chain.root_agent, chain.token(1), bob, scope)
    with pytest.raises(ValueError, match="not a registered"):
        adapter.delegate(AgentHandle(agent_id="ghost"), chain.token(1), bob, scope)
    assert adapter.delegate(alice, chain.token(1), bob, scope).chain_depth == 2


def test_unused_raw_token_helper() -> None:
    adapter, _, chain = _chain(1, seed=156)
    raw = raw_token(adapter, raw_links(adapter, chain.token(1)))
    assert raw.system == "vdap"
    assert canonical_json({"a": 1}) == b'{"a":1}'
