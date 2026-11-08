"""Caveat, expiry, depth, subset and intersection semantics."""

from contracts.enums import Action
from contracts.models import Request, Scope

from delegbench.oracle import (
    caveats_narrower,
    caveats_satisfied,
    expiry_valid,
    intersect,
    is_subset,
    scope_allows_request,
)


def scope(
    resource: str = "agents/alice/**",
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


def request(
    resource: str = "agents/alice/calendar",
    action: Action = Action.READ,
    args: dict[str, object] | None = None,
) -> Request:
    payload: dict[str, object] = {} if args is None else dict(args)
    return Request(
        request_id="req-1",
        resource=resource,
        action=action,
        args=payload,
    )


def test_caveats_narrower_numeric_bounds() -> None:
    assert caveats_narrower({"max_amount": 50}, {"max_amount": 100})
    assert caveats_narrower({"max_amount": 100}, {"max_amount": 100})
    assert not caveats_narrower({"max_amount": 150}, {"max_amount": 100})
    assert caveats_narrower({"min_clearance": 5}, {"min_clearance": 2})
    assert not caveats_narrower({"min_clearance": 1}, {"min_clearance": 2})
    assert caveats_narrower({"limit": 7}, {"limit": 7})
    assert not caveats_narrower({"limit": 8}, {"limit": 7})
    assert caveats_narrower({"max_amount": 50.0}, {"max_amount": 100})


def test_caveats_narrower_exact_and_types() -> None:
    assert caveats_narrower({"role": "admin"}, {"role": "admin"})
    assert not caveats_narrower({"role": "user"}, {"role": "admin"})
    assert caveats_narrower({"flag": True}, {"flag": True})
    assert not caveats_narrower({"flag": False}, {"flag": True})
    assert not caveats_narrower({"flag": 1}, {"flag": True})
    assert not caveats_narrower({"max_amount": True}, {"max_amount": 1})
    assert not caveats_narrower({"max_amount": "5"}, {"max_amount": 10})
    assert not caveats_narrower({"role": 5}, {"role": "admin"})


def test_caveats_cannot_be_removed_or_widened() -> None:
    assert not caveats_narrower({}, {"max_amount": 100})
    assert caveats_narrower({"max_amount": 100, "role": "admin"}, {"max_amount": 100})
    assert caveats_narrower({}, {})


def test_caveats_narrower_nan_is_only_equal_to_nan() -> None:
    nan = float("nan")
    assert caveats_narrower({"max_amount": nan}, {"max_amount": nan})
    assert not caveats_narrower({"max_amount": 1}, {"max_amount": nan})
    assert not caveats_narrower({"max_amount": nan}, {"max_amount": 1})


def test_caveats_satisfied_bound_mapping_and_boundaries() -> None:
    assert caveats_satisfied({"max_amount": 100}, {"amount": 100})
    assert caveats_satisfied({"max_amount": 100}, {"amount": 99.5})
    assert not caveats_satisfied({"max_amount": 100}, {"amount": 101})
    assert not caveats_satisfied({"max_amount": 100}, {})
    assert not caveats_satisfied({"max_amount": 100}, {"max_amount": 50})
    assert caveats_satisfied({"min_clearance": 2}, {"clearance": 2})
    assert not caveats_satisfied({"min_clearance": 2}, {"clearance": 1})
    assert not caveats_satisfied({"max_amount": 100}, {"amount": True})
    assert not caveats_satisfied({"max_amount": 100}, {"amount": "50"})
    assert not caveats_satisfied({"max_amount": float("nan")}, {"amount": 1})
    assert not caveats_satisfied({"max_amount": 100}, {"amount": float("nan")})


def test_caveats_satisfied_exact_values() -> None:
    assert caveats_satisfied({"role": "admin"}, {"role": "admin"})
    assert not caveats_satisfied({"role": "admin"}, {"role": "user"})
    assert caveats_satisfied({"flag": True}, {"flag": True})
    assert not caveats_satisfied({"flag": True}, {"flag": 1})
    assert caveats_satisfied({"limit": 5}, {"limit": 5.0})
    assert not caveats_satisfied({"limit": 5}, {"limit": 6})
    assert caveats_satisfied({"max_amount": 10}, {"amount": 1, "extra": [1, 2]})


def test_expiry_boundary_is_strict() -> None:
    assert expiry_valid(None, 1_000_000.0)
    assert expiry_valid(10.0, 9.999)
    assert not expiry_valid(10.0, 10.0)
    assert not expiry_valid(10.0, 10.001)
    assert not expiry_valid(float("nan"), 1.0)
    assert not expiry_valid(10.0, float("nan"))


def test_is_subset_actions_and_resource() -> None:
    parent = scope("agents/**", {Action.READ, Action.WRITE})
    child = scope("agents/alice/**", {Action.READ})
    assert is_subset(child, parent)
    assert not is_subset(parent, child)
    assert not is_subset(scope("agents/**", {Action.DELETE}), parent)
    assert is_subset(scope("agents/bob", {Action.READ}), parent)


def test_is_subset_expiry_and_depth_rules() -> None:
    unlimited = scope(expires_at=None, max_depth=None)
    capped = scope(expires_at=100.0, max_depth=3)
    tighter = scope(expires_at=50.0, max_depth=2)
    assert is_subset(capped, unlimited)
    assert is_subset(tighter, capped)
    assert not is_subset(unlimited, capped)
    assert not is_subset(scope(expires_at=150.0), capped)
    assert not is_subset(scope(max_depth=None), capped)
    assert not is_subset(scope(max_depth=4), capped)
    assert not is_subset(capped, scope(expires_at=None, max_depth=2))


def test_is_subset_caveats() -> None:
    parent = scope(caveats={"max_amount": 100, "role": "admin"})
    child = scope(caveats={"max_amount": 50, "role": "admin"})
    assert is_subset(child, parent)
    assert not is_subset(parent, child)
    assert not is_subset(scope(caveats={"max_amount": 100}), parent)
    assert is_subset(
        scope(caveats={"max_amount": 50, "role": "admin", "flag": True}),
        parent,
    )


def test_empty_scopes_are_subsets_of_everything() -> None:
    normal = scope("agents/**", {Action.READ})
    for empty in [
        scope(""),
        scope("", {Action.READ}),
        scope("agents/**", set()),
    ]:
        assert is_subset(empty, normal)
        assert is_subset(empty, empty)
        assert not is_subset(normal, empty)


def test_scope_allows_request() -> None:
    s = scope(
        "agents/alice/**",
        {Action.READ},
        caveats={"max_amount": 100},
        expires_at=10.0,
    )
    assert scope_allows_request(s, request(args={"amount": 100}), now=9.0)
    assert not scope_allows_request(s, request(args={"amount": 101}), now=9.0)
    assert not scope_allows_request(s, request(resource="agents/bob/x"), now=9.0)
    assert not scope_allows_request(s, request(action=Action.WRITE), now=9.0)
    assert not scope_allows_request(s, request(args={"amount": 1}), now=10.0)
    assert scope_allows_request(s, request(args={"amount": 1}), now=None)
    assert scope_allows_request(
        scope(caveats={"role": "admin"}),
        request(args={"role": "admin"}),
    )
    assert not scope_allows_request(
        scope(caveats={"role": "admin"}),
        request(args={}),
    )


def test_intersect_is_subset_of_both_and_tightens_fields() -> None:
    left = scope(
        "agents/*",
        {Action.READ, Action.WRITE},
        caveats={"max_amount": 100, "role": "admin"},
        expires_at=100.0,
        max_depth=4,
    )
    right = scope(
        "agents/alice",
        {Action.READ, Action.DELETE},
        caveats={"max_amount": 50, "flag": True},
        expires_at=80.0,
        max_depth=3,
    )
    both = intersect(left, right)
    assert is_subset(both, left)
    assert is_subset(both, right)
    assert both.resource == "agents/alice"
    assert both.actions == {Action.READ}
    assert both.caveats == {"max_amount": 50, "role": "admin", "flag": True}
    assert both.expires_at == 80.0
    assert both.max_depth == 3


def test_intersect_same_length_segment_globs_and_fallback() -> None:
    same = intersect(scope("agents/*"), scope("*/alice"))
    assert same.resource == "agents/alice"
    literal_vs_glob = intersect(scope("doc-*"), scope("doc-1"))
    assert literal_vs_glob.resource == "doc-1"
    disjoint = intersect(scope("agents/alice"), scope("agents/bob"))
    assert disjoint.resource == ""
    assert is_subset(disjoint, scope("agents/alice"))
    unrepresentable = intersect(scope("a*"), scope("*b"))
    assert unrepresentable.resource == ""
    recursive_mismatch = intersect(scope("agents/**"), scope("*/alice"))
    assert is_subset(recursive_mismatch, scope("agents/**"))
    assert is_subset(recursive_mismatch, scope("*/alice"))


def test_intersect_incompatible_caveats_collapses_to_empty_scope() -> None:
    left = scope(caveats={"role": "admin"})
    right = scope(caveats={"role": "user"})
    both = intersect(left, right)
    assert both.resource == ""
    assert both.actions == set()
    assert is_subset(both, left)
    assert is_subset(both, right)

    numeric = intersect(scope(caveats={"limit": 1}), scope(caveats={"limit": 2}))
    assert numeric.resource == ""


def test_intersect_numeric_bounds_and_special_values() -> None:
    both = intersect(
        scope(caveats={"max_amount": 100, "min_clearance": 2}),
        scope(caveats={"max_amount": 50, "min_clearance": 5}),
    )
    assert both.caveats == {"max_amount": 50, "min_clearance": 5}
    equal = intersect(scope(caveats={"limit": 5}), scope(caveats={"limit": 5.0}))
    assert equal.caveats == {"limit": 5}
    nan = float("nan")
    nan_both = intersect(scope(caveats={"max_amount": nan}), scope(caveats={"max_amount": nan}))
    assert nan_both.caveats["max_amount"] != nan_both.caveats["max_amount"]
    nan_mismatch = intersect(scope(caveats={"max_amount": nan}), scope(caveats={"max_amount": 1}))
    assert nan_mismatch.resource == ""
    assert intersect(scope(caveats={"flag": True}), scope(caveats={"flag": True})).caveats == {
        "flag": True
    }
    assert intersect(scope(resource=""), scope("agents/*")).resource == ""
