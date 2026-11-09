"""Ground-truth authorized() chain tests."""

from contracts.enums import Action
from contracts.models import Request, Scope

from delegbench.oracle import ChainLink, authorized, is_subset


def scope(
    resource: str = "agents/**",
    actions: set[Action] | None = None,
    caveats: dict[str, int | float | str | bool] | None = None,
    expires_at: float | None = None,
    max_depth: int | None = None,
) -> Scope:
    return Scope(
        resource=resource,
        actions={Action.READ} if actions is None else actions,
        caveats={} if caveats is None else caveats,
        expires_at=expires_at,
        max_depth=max_depth,
    )


def make_request(
    resource: str = "agents/alice/calendar",
    action: Action = Action.READ,
    args: dict[str, object] | None = None,
) -> Request:
    return Request(
        request_id="req-1",
        resource=resource,
        action=action,
        args={} if args is None else args,
    )


def test_valid_chain_is_authorized() -> None:
    root = scope("agents/**", {Action.READ, Action.WRITE}, expires_at=100.0, max_depth=3)
    child = scope("agents/alice/**", {Action.READ}, expires_at=80.0, max_depth=3)
    leaf = scope(
        "agents/alice/calendar",
        {Action.READ},
        caveats={"max_amount": 50},
        expires_at=60.0,
        max_depth=3,
    )
    req = make_request(args={"amount": 25})
    assert authorized([root, child, leaf], req, now=10.0)
    assert authorized([root, child, leaf], req, now=59.999)
    assert not authorized([root, child, leaf], req, now=60.0)
    assert not authorized([root, child, leaf], make_request(args={"amount": 51}), now=10.0)


def test_expiry_is_checked_on_every_link() -> None:
    root = scope(expires_at=10.0)
    child = scope(expires_at=20.0)
    assert not is_subset(child, root)
    assert not authorized([root, child], make_request(), now=15.0)
    assert not authorized([scope(expires_at=10.0)], make_request(), now=10.0)
    assert authorized([scope(expires_at=10.0)], make_request(), now=9.9)
    assert authorized([scope(expires_at=None)], make_request(), now=1e9)


def test_depth_boundary_root_zero_and_child_limits() -> None:
    root0 = scope(max_depth=0)
    child0 = scope(max_depth=0)
    assert authorized([root0], make_request(), now=0.0)
    assert not authorized([root0, child0], make_request(), now=0.0)

    root1 = scope(max_depth=1)
    child1 = scope(max_depth=1)
    assert authorized([root1, child1], make_request(), now=0.0)
    assert not authorized([root1, child1, scope(max_depth=1)], make_request(), now=0.0)

    root_unlimited = scope(max_depth=None)
    assert authorized([root_unlimited] * 8, make_request(), now=0.0)
    depth2 = scope(max_depth=2)
    assert authorized([depth2, depth2, depth2], make_request(), now=0.0)
    assert not authorized([depth2, depth2, depth2, depth2], make_request(), now=0.0)


def test_attenuation_required_between_links() -> None:
    root = scope("agents/**", {Action.READ, Action.WRITE}, expires_at=100.0, max_depth=4)
    widened_resource = scope("**", {Action.READ}, expires_at=100.0, max_depth=4)
    widened_action = scope(
        "agents/alice/**", {Action.READ, Action.DELETE}, expires_at=100.0, max_depth=4
    )
    widened_caveat = scope("agents/alice/**", {Action.READ}, expires_at=100.0, max_depth=4)
    widened_expiry = scope("agents/alice/**", {Action.READ}, expires_at=200.0, max_depth=4)
    widened_depth = scope("agents/alice/**", {Action.READ}, expires_at=100.0, max_depth=5)
    tight_root = scope(
        "agents/**", {Action.READ}, caveats={"max_amount": 100}, expires_at=100.0, max_depth=4
    )
    stripped_caveat = scope("agents/alice/**", {Action.READ}, expires_at=100.0, max_depth=4)

    assert not authorized([root, widened_resource], make_request(), now=1.0)
    assert not authorized([root, widened_action], make_request(), now=1.0)
    assert not authorized([root, widened_expiry], make_request(), now=1.0)
    assert not authorized([root, widened_depth], make_request(), now=1.0)
    assert not authorized([tight_root, stripped_caveat], make_request(), now=1.0)
    assert authorized(
        [root, scope("agents/alice/**", {Action.READ}, expires_at=50.0, max_depth=4)],
        make_request(),
        now=1.0,
    )
    assert authorized([root, widened_caveat], make_request(), now=1.0)


def test_revoked_set_token_and_issuer_ids() -> None:
    root = scope("agents/**", max_depth=4)
    child = scope("agents/alice/**", max_depth=4)
    leaf = scope("agents/alice/calendar", max_depth=4)
    chain = [
        ChainLink(scope=root, token_id="t0", issuer_id="root-agent"),
        ChainLink(scope=child, token_id="t1", issuer_id="alice"),
        ChainLink(scope=leaf, token_id="t2", issuer_id="bob"),
    ]
    req = make_request()
    assert authorized(chain, req, now=1.0, revoked_set=set())
    assert not authorized(chain, req, now=1.0, revoked_set={"t0"})
    assert not authorized(chain, req, now=1.0, revoked_set={"t1"})
    assert not authorized(chain, req, now=1.0, revoked_set={"t2"})
    assert not authorized(chain, req, now=1.0, revoked_set={"alice"})
    assert not authorized(chain, req, now=1.0, revoked_set={"root-agent"})
    assert authorized(chain, req, now=1.0, revoked_set={"unrelated"})


def test_plain_scopes_have_no_revocation_identity() -> None:
    root = scope("agents/**", max_depth=2)
    child = scope("agents/alice/**", max_depth=2)
    assert authorized([root, child], make_request(), now=1.0, revoked_set={"t0", "alice"})
    mixed = [ChainLink(scope=root, token_id="t0"), child]
    assert not authorized(mixed, make_request(), now=1.0, revoked_set={"t0"})


def test_empty_chain_and_request_scope_checks() -> None:
    assert not authorized([], make_request(), now=0.0)
    leaf = scope("agents/alice/calendar", {Action.READ})
    assert not authorized([leaf], make_request(resource="agents/bob/calendar"), now=0.0)
    assert not authorized([leaf], make_request(action=Action.WRITE), now=0.0)
    assert not authorized([scope("agents/alice/calendar", set())], make_request(), now=0.0)
    assert not authorized([scope("")], make_request(), now=0.0)
