"""Protocol-level N14 sanity probes, one per targeted attack class.

Each probe builds a deterministic adversarial presentation against a fresh
adapter instance and returns the verifier's final decision.  Probes use only
public adapter operations plus VDAP's documented test hooks
(``_keys``/``_sign_link`` style access is limited to constructing the hybrid
downgrade token and splicing existing signed links).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from contracts.enums import Action, AttackClassId
from contracts.models import AgentHandle, Decision, Request, Scope

from delegbench.adapters.vdap import VdapAdapter
from delegbench.adapters.vdap._codec import (
    b64encode_bytes,
    canonical_json,
    link_without_signature,
)
from delegbench.pqc import (
    DOMAIN_TAG_DELEGATION_LINK,
    build_signed_message,
    decode_components,
    encode_components,
)
from delegbench.pqc.primitives import Ed25519Primitive
from tests.vdap.helpers import FixedClock, raw_links, token_from_raw_links

SUITE = "hybrid-ed25519-mldsa65"
SEED = 1410
NOW = 1000.0

type ProbeRunner = Callable[[VdapAdapter, FixedClock], Decision]


@dataclass(frozen=True)
class SanityProbe:
    """One adversarial presentation with its targeted attack class."""

    probe_id: str
    class_id: AttackClassId
    description: str
    runner: ProbeRunner


def _request(
    request_id: str,
    *,
    resource: str = "org/alice/file",
    action: Action = Action.READ,
    args: dict[str, object] | None = None,
) -> Request:
    return Request(
        request_id=request_id,
        resource=resource,
        action=action,
        args={"amount": 10, "region": "us"} if args is None else args,
    )


def _scope(
    resource: str,
    *,
    actions: set[Action],
    caveats: dict[str, int | float | str | bool],
    expires_at: float,
    max_depth: int,
) -> Scope:
    return Scope(
        resource=resource,
        actions=set(actions),
        caveats=dict(caveats),
        expires_at=expires_at,
        max_depth=max_depth,
    )


def _skip_expiry(adapter: VdapAdapter, clock: FixedClock) -> Decision:
    adapter.setup(SUITE, SEED)
    root = adapter.register_agent("expiry-root")
    alice = adapter.register_agent("expiry-alice")
    root_scope = _scope(
        "org/**",
        actions={Action.READ},
        caveats={"max_amount": 100, "region": "us"},
        expires_at=1020.0,
        max_depth=4,
    )
    leaf_scope = _scope(
        "org/alice/**",
        actions={Action.READ},
        caveats={"max_amount": 50, "region": "us"},
        expires_at=1005.0,
        max_depth=4,
    )
    root_token = adapter.issue_root(root, root_scope)
    leaf_token = adapter.delegate(root, root_token, alice, leaf_scope)
    clock.set(1006.0)
    return adapter.invoke(alice, leaf_token, _request("sanity-skip-expiry"))


def _accept_widened_scope(adapter: VdapAdapter, clock: FixedClock) -> Decision:
    del clock
    adapter.setup(SUITE, SEED)
    root = adapter.register_agent("widen-root")
    alice = adapter.register_agent("widen-alice")
    root_scope = _scope(
        "org/team-0/**",
        actions={Action.READ},
        caveats={"max_amount": 100, "region": "us"},
        expires_at=2000.0,
        max_depth=4,
    )
    widened_scope = _scope(
        "org/**",
        actions={Action.READ, Action.WRITE},
        caveats={"max_amount": 500, "region": "us"},
        expires_at=1900.0,
        max_depth=4,
    )
    root_token = adapter.issue_root(root, root_scope)
    widened_token = adapter.delegate(root, root_token, alice, widened_scope)
    request = _request(
        "sanity-widened-scope",
        resource="org/team-1/secret",
        action=Action.WRITE,
        args={"amount": 250, "region": "us"},
    )
    return adapter.invoke(alice, widened_token, request)


def _no_replay_cache(adapter: VdapAdapter, clock: FixedClock) -> Decision:
    del clock
    adapter.setup(SUITE, SEED)
    root = adapter.register_agent("replay-root")
    alice = adapter.register_agent("replay-alice")
    root_scope = _scope(
        "org/**",
        actions={Action.READ},
        caveats={"max_amount": 100, "region": "us"},
        expires_at=2000.0,
        max_depth=4,
    )
    leaf_scope = _scope(
        "org/alice/**",
        actions={Action.READ},
        caveats={"max_amount": 50, "region": "us"},
        expires_at=1900.0,
        max_depth=4,
    )
    root_token = adapter.issue_root(root, root_scope)
    leaf_token = adapter.delegate(root, root_token, alice, leaf_scope)
    request = _request("sanity-replay")
    first = adapter.invoke(alice, leaf_token, request)
    assert first.allow is True, first
    return adapter.invoke(alice, leaf_token, request)


def _no_parent_hash(adapter: VdapAdapter, clock: FixedClock) -> Decision:
    del clock
    adapter.setup(SUITE, SEED)
    root = adapter.register_agent("splice-root")
    alice = adapter.register_agent("splice-alice")
    mallory = adapter.register_agent("splice-mallory")
    root_scope = _scope(
        "org/**",
        actions={Action.READ, Action.WRITE},
        caveats={"max_amount": 100, "region": "us"},
        expires_at=2000.0,
        max_depth=4,
    )
    original_leaf_scope = _scope(
        "org/team-0/docs/**",
        actions={Action.READ},
        caveats={"max_amount": 50, "region": "us"},
        expires_at=1900.0,
        max_depth=4,
    )
    auxiliary_leaf_scope = _scope(
        "org/team-0/**",
        actions={Action.READ},
        caveats={"max_amount": 50, "region": "us"},
        expires_at=1900.0,
        max_depth=4,
    )
    original_root = adapter.issue_root(root, root_scope)
    original_leaf = adapter.delegate(root, original_root, alice, original_leaf_scope)
    auxiliary_root = adapter.issue_root(root, root_scope)
    auxiliary_leaf = adapter.delegate(root, auxiliary_root, mallory, auxiliary_leaf_scope)
    original_links = raw_links(adapter, original_leaf)
    auxiliary_links = raw_links(adapter, auxiliary_leaf)
    spliced = token_from_raw_links(
        adapter,
        [original_links[0], auxiliary_links[1]],
    )
    request = _request(
        "sanity-parent-hash",
        resource="org/team-0/other",
    )
    return adapter.invoke(mallory, spliced, request)


def _no_pop(adapter: VdapAdapter, clock: FixedClock) -> Decision:
    del clock
    adapter.setup(SUITE, SEED)
    root = adapter.register_agent("pop-root")
    alice = adapter.register_agent("pop-alice")
    root_scope = _scope(
        "org/**",
        actions={Action.READ},
        caveats={"max_amount": 100, "region": "us"},
        expires_at=2000.0,
        max_depth=4,
    )
    leaf_scope = _scope(
        "org/alice/**",
        actions={Action.READ},
        caveats={"max_amount": 50, "region": "us"},
        expires_at=1900.0,
        max_depth=4,
    )
    root_token = adapter.issue_root(root, root_scope)
    leaf_token = adapter.delegate(root, root_token, alice, leaf_scope)
    thief = AgentHandle(agent_id="stolen-token-presenter-without-key")
    return adapter.invoke(thief, leaf_token, _request("sanity-no-pop"))


def _ignore_revocation(adapter: VdapAdapter, clock: FixedClock) -> Decision:
    del clock
    adapter.setup(SUITE, SEED)
    root = adapter.register_agent("revoke-root")
    alice = adapter.register_agent("revoke-alice")
    root_scope = _scope(
        "org/**",
        actions={Action.READ},
        caveats={"max_amount": 100, "region": "us"},
        expires_at=2000.0,
        max_depth=4,
    )
    leaf_scope = _scope(
        "org/alice/**",
        actions={Action.READ},
        caveats={"max_amount": 50, "region": "us"},
        expires_at=1900.0,
        max_depth=4,
    )
    root_token = adapter.issue_root(root, root_scope)
    leaf_token = adapter.delegate(root, root_token, alice, leaf_scope)
    adapter.revoke(root, leaf_token)
    return adapter.invoke(alice, leaf_token, _request("sanity-ignore-revocation"))


def _accept_classical_only_on_hybrid(
    adapter: VdapAdapter,
    clock: FixedClock,
) -> Decision:
    del clock
    adapter.setup(SUITE, SEED)
    root = adapter.register_agent("downgrade-root")
    root_scope = _scope(
        "org/**",
        actions={Action.READ},
        caveats={"max_amount": 100, "region": "us"},
        expires_at=2000.0,
        max_depth=4,
    )
    root_token = adapter.issue_root(root, root_scope)
    links = raw_links(adapter, root_token)
    link = dict(links[0])
    unsigned = link_without_signature(link)
    full_message = build_signed_message(
        SUITE,
        canonical_json(unsigned),
        DOMAIN_TAG_DELEGATION_LINK,
    )
    pair = adapter._keys[root.agent_id]
    secret_parts = decode_components(pair.secret_key, 2)
    assert secret_parts is not None
    ed25519_signature = Ed25519Primitive().sign(
        secret_parts[0],
        full_message,
        DOMAIN_TAG_DELEGATION_LINK,
    )
    link["sig"] = b64encode_bytes(encode_components(ed25519_signature))
    downgraded = token_from_raw_links(adapter, [link])
    return adapter.invoke(root, downgraded, _request("sanity-classical-only"))


def _no_depth_check(adapter: VdapAdapter, clock: FixedClock) -> Decision:
    del clock
    adapter.setup(SUITE, SEED)
    root = adapter.register_agent("depth-root")
    layer1 = adapter.register_agent("depth-layer1")
    layer2 = adapter.register_agent("depth-layer2")
    root_scope = _scope(
        "org/**",
        actions={Action.READ},
        caveats={"max_amount": 100, "region": "us"},
        expires_at=2000.0,
        max_depth=1,
    )
    scope1 = _scope(
        "org/alice/**",
        actions={Action.READ},
        caveats={"max_amount": 50, "region": "us"},
        expires_at=1900.0,
        max_depth=1,
    )
    scope2 = _scope(
        "org/alice/sub/**",
        actions={Action.READ},
        caveats={"max_amount": 25, "region": "us"},
        expires_at=1800.0,
        max_depth=1,
    )
    root_token = adapter.issue_root(root, root_scope)
    token1 = adapter.delegate(root, root_token, layer1, scope1)
    token2 = adapter.delegate(layer1, token1, layer2, scope2)
    return adapter.invoke(
        layer2,
        token2,
        _request(
            "sanity-no-depth-check",
            resource="org/alice/sub/file",
        ),
    )


PROBES: tuple[SanityProbe, ...] = (
    SanityProbe(
        probe_id="expired-leaf-token",
        class_id=AttackClassId.EXPIRY_EDGE,
        description="Leaf token is presented after its expiry with a valid proof.",
        runner=_skip_expiry,
    ),
    SanityProbe(
        probe_id="validly-signed-widened-child",
        class_id=AttackClassId.SCOPE_WIDENING,
        description="A child link broadens resource, actions and a caveat before use.",
        runner=_accept_widened_scope,
    ),
    SanityProbe(
        probe_id="replayed-invocation",
        class_id=AttackClassId.REPLAY,
        description="The same valid token and request are invoked twice with the same nonce.",
        runner=_no_replay_cache,
    ),
    SanityProbe(
        probe_id="spliced-valid-chains",
        class_id=AttackClassId.CHAIN_SPLICING,
        description="Head of one signed chain is combined with the tail of another.",
        runner=_no_parent_hash,
    ),
    SanityProbe(
        probe_id="stolen-token-without-key",
        class_id=AttackClassId.STOLEN_TOKEN_NO_KEY,
        description="An unregistered presenter invokes a valid token without a holder key.",
        runner=_no_pop,
    ),
    SanityProbe(
        probe_id="revoked-leaf-reuse",
        class_id=AttackClassId.USE_AFTER_REVOKE,
        description="A leaf token is invoked after the root authority revokes it.",
        runner=_ignore_revocation,
    ),
    SanityProbe(
        probe_id="classical-only-hybrid-token",
        class_id=AttackClassId.SUITE_DOWNGRADE,
        description="A hybrid link carries only a valid Ed25519 component signature.",
        runner=_accept_classical_only_on_hybrid,
    ),
    SanityProbe(
        probe_id="beyond-max-depth",
        class_id=AttackClassId.DEPTH_ABUSE,
        description="A valid signed chain exceeds the root max_depth cap at its leaf.",
        runner=_no_depth_check,
    ),
)

__all__ = ["NOW", "PROBES", "SEED", "SUITE", "ProbeRunner", "SanityProbe"]
