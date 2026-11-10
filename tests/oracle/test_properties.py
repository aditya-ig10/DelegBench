"""Hypothesis property tests for the oracle scope lattice."""

from __future__ import annotations

import math
from collections.abc import Mapping

from contracts.enums import Action
from contracts.models import CaveatValue, JsonValue, Request, Scope
from hypothesis import given, settings
from hypothesis import strategies as st

from delegbench.oracle import (
    caveats_narrower,
    caveats_satisfied,
    intersect,
    is_subset,
    normalize_resource,
    resource_contains,
    resource_matches,
    scope_allows_request,
)

SETTINGS = settings(max_examples=100, deadline=None, derandomize=True)

SEGMENT_CHOICES = [
    "agents",
    "alice",
    "bob",
    "calendar",
    "docs",
    "projects",
    "*",
    "**",
    "a*",
    "*b",
    "al*ce",
]
CONCRETE_SEGMENT_CHOICES = [
    "agents",
    "alice",
    "bob",
    "calendar",
    "docs",
    "projects",
    "a",
    "ab",
    "abc",
    "alice2",
]
CAVEAT_KEYS = ["max_amount", "min_clearance", "role", "flag", "limit"]
CAVEAT_VALUES = st.one_of(
    st.integers(-50, 50),
    st.floats(-50, 50, allow_nan=False, allow_infinity=False),
    st.sampled_from(["admin", "user", "read"]),
    st.booleans(),
)
CAVEATS = st.dictionaries(st.sampled_from(CAVEAT_KEYS), CAVEAT_VALUES, max_size=3)

resource_patterns = st.lists(st.sampled_from(SEGMENT_CHOICES), min_size=0, max_size=4).map("/".join)
concrete_paths = st.lists(st.sampled_from(CONCRETE_SEGMENT_CHOICES), min_size=1, max_size=4).map(
    "/".join
)
action_sets = st.sets(st.sampled_from(list(Action)), max_size=4)
expiries = st.one_of(
    st.none(),
    st.floats(0, 100, allow_nan=False, allow_infinity=False),
)
finite_expiries = st.floats(0, 100, allow_nan=False, allow_infinity=False)
depths = st.one_of(st.none(), st.integers(0, 4))


@st.composite
def scopes(draw: st.DrawFn) -> Scope:
    return Scope(
        resource=draw(resource_patterns),
        actions=set(draw(action_sets)),
        caveats=draw(CAVEATS),
        expires_at=draw(expiries),
        max_depth=draw(depths),
    )


def _is_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _bound_kind(key: str) -> str:
    if key.startswith("max_"):
        return "max"
    if key.startswith("min_"):
        return "min"
    return "exact"


def _caveats_satisfiable(caveats: Mapping[str, CaveatValue]) -> bool:
    for key, bound in caveats.items():
        if _bound_kind(key) in ("max", "min"):
            if not _is_number(bound) or math.isnan(float(bound)):
                return False
        elif isinstance(bound, float) and math.isnan(bound):
            return False
    return True


def _satisfying_args(caveats: Mapping[str, CaveatValue]) -> dict[str, JsonValue]:
    args: dict[str, JsonValue] = {}
    for key, bound in caveats.items():
        kind = _bound_kind(key)
        arg_key = key.split("_", 1)[1] if kind in ("max", "min") else key
        args[arg_key] = bound
    return args


@st.composite
def narrowed_caveats(draw: st.DrawFn, parent: Mapping[str, CaveatValue]) -> dict[str, CaveatValue]:
    child: dict[str, CaveatValue] = {}
    for key, value in parent.items():
        if _is_number(value) and not isinstance(value, bool) and draw(st.booleans()):
            kind = _bound_kind(key)
            if kind == "max":
                child[key] = value - draw(st.floats(0, 30, allow_nan=False))
            elif kind == "min":
                child[key] = value + draw(st.floats(0, 30, allow_nan=False))
            else:
                child[key] = value
        else:
            child[key] = value
    if draw(st.booleans()):
        extra_key = draw(st.sampled_from(CAVEAT_KEYS))
        if extra_key not in child:
            child[extra_key] = draw(CAVEAT_VALUES)
    return child


@st.composite
def narrowed_resource(draw: st.DrawFn, parent: str) -> str:
    tokens = normalize_resource(parent)
    child_tokens: list[str] = []
    for token in tokens:
        if token == "**":
            if draw(st.booleans()):
                child_tokens.append("**")
            else:
                count = draw(st.integers(0, 2))
                for _ in range(count):
                    child_tokens.append(draw(st.sampled_from(CONCRETE_SEGMENT_CHOICES)))
        elif token == "*":
            if draw(st.booleans()):
                child_tokens.append("*")
            else:
                child_tokens.append(draw(st.sampled_from(CONCRETE_SEGMENT_CHOICES)))
        elif "*" in token:
            if draw(st.booleans()):
                child_tokens.append(token)
            else:
                child_tokens.append(token.replace("*", "x"))
        else:
            child_tokens.append(token)
    return "/".join(child_tokens)


@st.composite
def narrowed_scope(draw: st.DrawFn, parent: Scope) -> Scope:
    resource = draw(narrowed_resource(parent.resource))
    actions = parent.actions & draw(action_sets)
    caveats = draw(narrowed_caveats(parent.caveats))
    if parent.expires_at is None:
        expires_at = draw(expiries)
    else:
        expires_at = parent.expires_at * draw(
            st.floats(0, 1, allow_nan=False, allow_infinity=False)
        )
    max_depth = draw(depths) if parent.max_depth is None else draw(st.integers(0, parent.max_depth))
    return Scope(
        resource=resource,
        actions=actions,
        caveats=caveats,
        expires_at=expires_at,
        max_depth=max_depth,
    )


@st.composite
def contained_resource_pairs(draw: st.DrawFn) -> tuple[str, str]:
    parent = draw(resource_patterns)
    child = draw(narrowed_resource(parent))
    return child, parent


@st.composite
def resource_chains(draw: st.DrawFn) -> tuple[str, str, str]:
    top = draw(resource_patterns)
    middle = draw(narrowed_resource(top))
    child = draw(narrowed_resource(middle))
    return child, middle, top


@st.composite
def scope_chains(draw: st.DrawFn) -> tuple[Scope, Scope, Scope]:
    top = draw(scopes())
    middle = draw(narrowed_scope(top))
    child = draw(narrowed_scope(middle))
    return child, middle, top


@st.composite
def equivalent_resource_pairs(draw: st.DrawFn) -> tuple[str, str]:
    segments = draw(st.lists(st.sampled_from(SEGMENT_CHOICES), min_size=0, max_size=4))
    raw = "/".join(segments)
    decorated = "/" + raw.replace("/", "//") + "/"
    if segments and segments[0] == "**":
        decorated = "**/" + decorated
    return raw, decorated


@st.composite
def equivalent_scope_pairs(draw: st.DrawFn) -> tuple[Scope, Scope]:
    base = draw(scopes())
    segments = list(normalize_resource(base.resource))
    decorated = "/" + "/".join(segments) + "/"
    if segments and segments[0] == "**":
        decorated = "**/" + decorated
    caveats: dict[str, CaveatValue] = {}
    for key, value in base.caveats.items():
        if _is_number(value) and not isinstance(value, bool):
            caveats[key] = float(value)
        else:
            caveats[key] = value
    twin = base.model_copy(update={"resource": decorated, "caveats": caveats})
    return base, twin


ARG_VALUES = st.one_of(
    st.integers(-100, 100),
    st.floats(-100, 100, allow_nan=False, allow_infinity=False),
    st.sampled_from(["admin", "user", "read"]),
    st.booleans(),
    st.none(),
)
ARGS = st.dictionaries(
    st.sampled_from(["amount", "clearance", "role", "flag", "limit", "max_amount"]),
    ARG_VALUES,
    max_size=4,
)


@st.composite
def requests(draw: st.DrawFn) -> Request:
    return Request(
        request_id="req-prop",
        resource=draw(concrete_paths),
        action=draw(st.sampled_from(list(Action))),
        args=draw(ARGS),
        audience=draw(st.one_of(st.none(), st.sampled_from(["gateway", "tool"]))),
    )


@st.composite
def witnesses(draw: st.DrawFn, pattern: str) -> str:
    tokens = normalize_resource(pattern)
    if not tokens:
        return draw(concrete_paths)
    out: list[str] = []
    for token in tokens:
        if token == "**":
            if draw(st.booleans()):
                out.append(draw(st.sampled_from(CONCRETE_SEGMENT_CHOICES)))
        elif token == "*":
            out.append(draw(st.sampled_from(CONCRETE_SEGMENT_CHOICES)))
        elif "*" in token:
            out.append(token.replace("*", "x"))
        else:
            out.append(token)
    if not out:
        return draw(st.sampled_from(CONCRETE_SEGMENT_CHOICES))
    return "/".join(out)


@st.composite
def narrowing_cases(draw: st.DrawFn) -> tuple[Scope, Scope, Request, float]:
    parent = draw(scopes())
    child = draw(narrowed_scope(parent))
    if (
        draw(st.booleans())
        and child.actions
        and normalize_resource(child.resource)
        and _caveats_satisfiable(child.caveats)
    ):
        action = draw(st.sampled_from(sorted(child.actions, key=lambda item: item.value)))
        resource = draw(witnesses(child.resource))
        args = draw(ARGS)
        args.update(_satisfying_args(child.caveats))
        request = Request(
            request_id="req-narrow",
            resource=resource,
            action=action,
            args=args,
        )
        now = draw(finite_expiries) if child.expires_at is None else child.expires_at - 1.0
    else:
        request = draw(requests())
        now = draw(st.floats(0, 150, allow_nan=False, allow_infinity=False))
    return child, parent, request, now


@st.composite
def caveat_satisfaction_cases(
    draw: st.DrawFn,
) -> tuple[dict[str, CaveatValue], dict[str, CaveatValue], dict[str, JsonValue]]:
    parent = draw(CAVEATS)
    child = draw(narrowed_caveats(parent))
    if _caveats_satisfiable(child) and draw(st.booleans()):
        args: dict[str, JsonValue] = dict(draw(ARGS))
        args.update(_satisfying_args(child))
    else:
        args = draw(ARGS)
    return child, parent, args


@SETTINGS
@given(pattern=resource_patterns)
def test_resource_containment_is_reflexive(pattern: str) -> None:
    assert resource_contains(pattern, pattern)


@SETTINGS
@given(chain=resource_chains())
def test_resource_containment_is_transitive_along_narrowing(
    chain: tuple[str, str, str],
) -> None:
    child, middle, top = chain
    assert resource_contains(middle, top)
    assert resource_contains(child, middle)
    assert resource_contains(child, top)


@SETTINGS
@given(pair=contained_resource_pairs(), concrete=concrete_paths)
def test_resource_containment_implies_matching_implication(
    pair: tuple[str, str], concrete: str
) -> None:
    child, parent = pair
    assert resource_contains(child, parent)
    if resource_matches(child, concrete):
        assert resource_matches(parent, concrete)


@SETTINGS
@given(pair=equivalent_resource_pairs(), concrete=concrete_paths)
def test_resource_containment_antisymmetry_up_to_language_equality(
    pair: tuple[str, str], concrete: str
) -> None:
    left, right = pair
    assert resource_contains(left, right)
    assert resource_contains(right, left)
    assert resource_matches(left, concrete) == resource_matches(right, concrete)


@SETTINGS
@given(scope=scopes())
def test_is_subset_is_reflexive(scope: Scope) -> None:
    assert is_subset(scope, scope)


@SETTINGS
@given(chain=scope_chains())
def test_is_subset_is_transitive_along_narrowing(
    chain: tuple[Scope, Scope, Scope],
) -> None:
    child, middle, top = chain
    assert is_subset(middle, top)
    assert is_subset(child, middle)
    assert is_subset(child, top)


@SETTINGS
@given(case=narrowing_cases())
def test_narrowing_never_widens_requests(case: tuple[Scope, Scope, Request, float]) -> None:
    child, parent, request, now = case
    assert is_subset(child, parent)
    if scope_allows_request(child, request, now):
        assert scope_allows_request(parent, request, now)


@SETTINGS
@given(case=caveat_satisfaction_cases())
def test_caveat_narrowing_preserves_argument_satisfaction(
    case: tuple[dict[str, CaveatValue], dict[str, CaveatValue], dict[str, JsonValue]],
) -> None:
    child, parent, args = case
    assert caveats_narrower(child, parent)
    if caveats_satisfied(child, args):
        assert caveats_satisfied(parent, args)


@SETTINGS
@given(left=scopes(), right=scopes())
def test_intersection_is_subset_of_both(left: Scope, right: Scope) -> None:
    both = intersect(left, right)
    assert is_subset(both, left)
    assert is_subset(both, right)


@SETTINGS
@given(pair=equivalent_scope_pairs(), request=requests(), now=finite_expiries)
def test_mutual_subset_implies_semantic_equivalence(
    pair: tuple[Scope, Scope], request: Request, now: float
) -> None:
    left, right = pair
    assert is_subset(left, right)
    assert is_subset(right, left)
    assert scope_allows_request(left, request, now) == scope_allows_request(right, request, now)


@SETTINGS
@given(scope=scopes(), action=st.sampled_from(list(Action)))
def test_removing_an_action_narrows(scope: Scope, action: Action) -> None:
    narrowed = scope.model_copy(update={"actions": scope.actions - {action}})
    assert is_subset(narrowed, scope)


@SETTINGS
@given(
    parent=scopes().filter(
        lambda s: (
            bool(normalize_resource(s.resource))
            and bool(s.actions)
            and len(s.actions) < len(Action)
        )
    )
)
def test_adding_an_action_widens_and_is_not_narrowing(parent: Scope) -> None:
    missing = [action for action in Action if action not in parent.actions]
    widened = parent.model_copy(update={"actions": parent.actions | set(missing[:1])})
    assert is_subset(parent, widened)
    assert not is_subset(widened, parent)


@SETTINGS
@given(parent=scopes().filter(lambda s: bool(normalize_resource(s.resource)) and bool(s.actions)))
def test_adding_a_caveat_narrows(parent: Scope) -> None:
    extra_key = next(key for key in CAVEAT_KEYS if key not in parent.caveats)
    rhs = dict(parent.caveats)
    rhs[extra_key] = 1
    child = parent.model_copy(update={"caveats": rhs})
    assert is_subset(child, parent)
    assert not is_subset(parent, child)


@SETTINGS
@given(scope=scopes(), expiry=expiries, depth=depths)
def test_tightening_expiry_and_depth_narrows(
    scope: Scope, expiry: float | None, depth: int | None
) -> None:
    narrowed_expiry = _min_expiry(scope.expires_at, expiry)
    narrowed_depth = _min_depth(scope.max_depth, depth)
    narrower = scope.model_copy(update={"expires_at": narrowed_expiry, "max_depth": narrowed_depth})
    assert is_subset(narrower, scope)


def _min_expiry(left: float | None, right: float | None) -> float | None:
    if left is None:
        return right
    if right is None:
        return left
    return min(left, right)


def _min_depth(left: int | None, right: int | None) -> int | None:
    if left is None:
        return right
    if right is None:
        return left
    return min(left, right)
