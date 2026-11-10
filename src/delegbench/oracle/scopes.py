"""Scope lattice and ground-truth authorization semantics.

The oracle answers one question independently of every protocol adapter: given
an ordered delegation chain of scopes (root to leaf), a request, a timestamp
and a revocation set, is the request authorized?

Scope semantics
---------------
Actions
    A scope authorizes a set of actions.  A child is narrower when its action
    set is a subset of the parent's.

Resources
    Glob-aware language containment via :func:`resource_contains`.  A scope
    whose resource normalizes to the empty pattern (or whose action set is
    empty) authorizes nothing and is therefore a subset of every scope.

Caveats
    Caveats constrain request arguments.  Numeric caveats whose key starts with
    ``max_`` are upper bounds (e.g. ``max_amount`` constrains the request arg
    ``amount``); smaller or equal is narrower.  Numeric caveats whose key
    starts with ``min_`` are lower bounds (e.g. ``min_clearance`` constrains
    the request arg ``clearance``); larger or equal is narrower.  Any other
    numeric caveat is compared by equality because its direction is unknown,
    and booleans and strings are compared by exact type and value.  A
    narrowing may add new caveats or tighten existing ones; every parent
    caveat must survive with an equal or stricter value.  Removing a parent
    caveat is widening and is rejected.  ``NaN`` caveat values are
    pathological and only compare equal to another ``NaN``.

    Request argument lookup strips the ``max_``/``min_`` prefix for bound
    caveats; exact caveats look up the argument with the same key.  A missing
    argument fails the caveat.  Numeric bounds require a numeric (non-boolean)
    argument and compare inclusively (``amount <= max_amount``); booleans,
    strings and exact numeric caveats require an argument of the same type and
    value.  Extra request arguments are unrestricted.

Expiry
    ``expires_at=None`` means no expiry (infinite).  A scope is expired at
    ``now`` when ``expires_at`` is not ``None`` and ``now >= expires_at``, so
    validity is the strict half-open interval ``now < expires_at``.  A child
    expiry must be less than or equal to the parent expiry.

Depth
    The root link of a chain is at depth 0; each delegation increments depth
    by one.  ``max_depth=None`` means unlimited.  A link at index ``i`` is only
    usable when ``max_depth is None or i <= max_depth``.  A child scope must
    have ``max_depth <= parent.max_depth`` (with ``None`` as infinity), so the
    root cap bounds the whole chain.

Authorization
    :func:`authorized` returns true iff the chain is non-empty, no link's
    ``token_id``/``issuer_id`` is in ``revoked_set``, every link is within its
    max depth and not expired at ``now``, every child scope is a subset of its
    parent scope (attenuation), and the leaf scope allows the request.
    ``audience`` is not part of ``Scope`` in the frozen contracts and is
    therefore not evaluated by the oracle.
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence, Set
from dataclasses import dataclass
from typing import TypeGuard

from contracts.models import CaveatValue, Request, Scope

from delegbench.oracle.resources import (
    normalize_resource,
    resource_contains,
    resource_matches,
)

__all__ = [
    "ChainLink",
    "authorized",
    "caveats_narrower",
    "caveats_satisfied",
    "expiry_valid",
    "intersect",
    "is_subset",
    "scope_allows_request",
]


@dataclass(frozen=True)
class ChainLink:
    """A scope link in a delegation chain with optional revocation identifiers.

    ``token_id`` is the link's unique id/jti and ``issuer_id`` is the agent
    that issued the link.  Revoking either identifier in the oracle's
    ``revoked_set`` invalidates the chain (revoking an issuer revokes its
    subtree).
    """

    scope: Scope
    token_id: str | None = None
    issuer_id: str | None = None


def _is_number(value: object) -> TypeGuard[int | float]:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _is_nan(value: object) -> bool:
    return isinstance(value, float) and math.isnan(value)


def _bound_kind(key: str) -> str:
    if key.startswith("max_"):
        return "max"
    if key.startswith("min_"):
        return "min"
    return "exact"


def _expiry_valid(expires_at: float | None, now: float) -> bool:
    if expires_at is None:
        return True
    if _is_nan(expires_at) or _is_nan(now):
        return False
    return now < expires_at


def expiry_valid(expires_at: float | None, now: float) -> bool:
    """Return whether a scope with ``expires_at`` is valid at ``now``.

    Validity is strict: ``now == expires_at`` is already expired.  ``None``
    never expires.
    """

    return _expiry_valid(expires_at, now)


def _expiry_narrower(child: float | None, parent: float | None) -> bool:
    if parent is None:
        return True
    if child is None:
        return False
    if _is_nan(child):
        return True
    if _is_nan(parent):
        return False
    return child <= parent


def _depth_narrower(child: int | None, parent: int | None) -> bool:
    if parent is None:
        return True
    if child is None:
        return False
    return child <= parent


def _caveat_value_narrower(key: str, child: CaveatValue, parent: CaveatValue) -> bool:
    if isinstance(parent, bool):
        return isinstance(child, bool) and child == parent
    if isinstance(parent, str):
        return isinstance(child, str) and child == parent
    if _is_number(parent):
        if not _is_number(child):
            return False
        if _is_nan(parent) or _is_nan(child):
            return _is_nan(parent) and _is_nan(child)
        kind = _bound_kind(key)
        if kind == "max":
            return child <= parent
        if kind == "min":
            return child >= parent
        return child == parent
    return False


def caveats_narrower(
    child: Mapping[str, CaveatValue],
    parent: Mapping[str, CaveatValue],
) -> bool:
    """Return whether ``child`` caveats are at least as strict as ``parent``.

    Every parent caveat must be present in ``child`` with an equal or stricter
    value.  Extra caveats in ``child`` are allowed because they only restrict
    further.
    """

    for key, parent_value in parent.items():
        if key not in child:
            return False
        if not _caveat_value_narrower(key, child[key], parent_value):
            return False
    return True


def _arg_matches_caveat(key: str, bound: CaveatValue, value: object) -> bool:
    kind = _bound_kind(key)
    if kind in ("max", "min"):
        if not _is_number(bound) or not _is_number(value):
            return False
        if _is_nan(bound) or _is_nan(value):
            return False
        if kind == "max":
            return value <= bound
        return value >= bound

    if isinstance(bound, bool):
        return isinstance(value, bool) and value == bound
    if isinstance(bound, str):
        return isinstance(value, str) and value == bound
    if _is_number(bound):
        if not _is_number(value):
            return False
        if _is_nan(bound) or _is_nan(value):
            return False
        return value == bound
    return False


def caveats_satisfied(
    caveats: Mapping[str, CaveatValue],
    args: Mapping[str, object],
) -> bool:
    """Return whether request ``args`` satisfy every caveat in ``caveats``.

    ``max_<name>`` and ``min_<name>`` bounds read ``args["<name>"]``; exact
    caveats read ``args["<key>"]``.  Missing arguments fail the caveat.
    """

    for key, bound in caveats.items():
        kind = _bound_kind(key)
        arg_key = key.split("_", 1)[1] if kind in ("max", "min") else key
        if arg_key not in args:
            return False
        if not _arg_matches_caveat(key, bound, args[arg_key]):
            return False
    return True


def _scope_is_empty(scope: Scope) -> bool:
    return not normalize_resource(scope.resource) or not scope.actions


def is_subset(child: Scope, parent: Scope) -> bool:
    """Return whether every request allowed by ``child`` is allowed by ``parent``.

    A scope with an empty resource pattern or an empty action set authorizes
    nothing, so it is a subset of every scope (and only an empty parent
    contains nothing else).  Otherwise this checks action subset, glob-aware
    resource containment, caveat narrowing, expiry ordering and max-depth
    ordering.  The relation is reflexive and transitive; two scopes are
    antisymmetric only up to semantic equivalence (glob patterns that denote
    the same language are mutually subsets).
    """

    if _scope_is_empty(child):
        return True
    if _scope_is_empty(parent):
        return False
    if not child.actions <= parent.actions:
        return False
    if not resource_contains(child.resource, parent.resource):
        return False
    if not caveats_narrower(child.caveats, parent.caveats):
        return False
    if not _expiry_narrower(child.expires_at, parent.expires_at):
        return False
    return _depth_narrower(child.max_depth, parent.max_depth)


def scope_allows_request(
    scope: Scope,
    request: Request,
    now: float | None = None,
) -> bool:
    """Return whether ``request`` is inside ``scope`` at time ``now``.

    Checks the request action, concrete resource containment, request argument
    caveats, and (when ``now`` is provided) that the scope has not expired.
    """

    if request.action not in scope.actions:
        return False
    if not resource_matches(scope.resource, request.resource):
        return False
    if not caveats_satisfied(scope.caveats, request.args):
        return False
    return now is None or _expiry_valid(scope.expires_at, now)


def _intersect_segment(left: str, right: str) -> str | None:
    if left == right:
        return left
    if left == "*":
        return right
    if right == "*":
        return left
    if "*" not in left:
        return left if resource_matches(right, left) else None
    if "*" not in right:
        return right if resource_matches(left, right) else None
    return None


def _intersect_resources(left: str, right: str) -> str:
    left_segments = normalize_resource(left)
    right_segments = normalize_resource(right)
    if not left_segments or not right_segments:
        return ""
    if resource_contains(right, left):
        return right
    if resource_contains(left, right):
        return left
    if (
        "**" not in left_segments
        and "**" not in right_segments
        and len(left_segments) == len(right_segments)
    ):
        merged: list[str] = []
        for left_seg, right_seg in zip(left_segments, right_segments, strict=True):
            segment = _intersect_segment(left_seg, right_seg)
            if segment is None:
                return ""
            merged.append(segment)
        return "/".join(merged)
    return ""


def _narrow_two_caveats(key: str, left: CaveatValue, right: CaveatValue) -> CaveatValue | None:
    left_num = _is_number(left)
    right_num = _is_number(right)
    if left_num and right_num:
        if _is_nan(left) or _is_nan(right):
            if _is_nan(left) and _is_nan(right):
                return left
            return None
        kind = _bound_kind(key)
        if kind == "max":
            return min(left, right)
        if kind == "min":
            return max(left, right)
        return left if left == right else None
    if isinstance(left, bool) and isinstance(right, bool):
        return left if left == right else None
    if isinstance(left, str) and isinstance(right, str):
        return left if left == right else None
    return None


def _merge_caveats(
    left: Mapping[str, CaveatValue],
    right: Mapping[str, CaveatValue],
) -> dict[str, CaveatValue] | None:
    merged: dict[str, CaveatValue] = {}
    for key in set(left) | set(right):
        if key in left and key in right:
            value = _narrow_two_caveats(key, left[key], right[key])
            if value is None:
                return None
            merged[key] = value
        elif key in left:
            merged[key] = left[key]
        else:
            merged[key] = right[key]
    return merged


def _min_expiry(left: float | None, right: float | None) -> float | None:
    if left is None:
        return right
    if right is None:
        return left
    if _is_nan(left) or _is_nan(right):
        return left if _is_nan(left) else right
    return min(left, right)


def _min_depth(left: int | None, right: int | None) -> int | None:
    if left is None:
        return right
    if right is None:
        return left
    return min(left, right)


def intersect(left: Scope, right: Scope) -> Scope:
    """Return a scope that is a subset of both ``left`` and ``right``.

    Resource intersection is exact when one pattern contains the other or when
    both are non-recursive patterns of equal segment length with intersectable
    segments; otherwise the result resource is the empty pattern (a sound
    under-approximation, since a single glob cannot always express an
    intersection).  Actions are intersected, caveat bounds are tightened
    (incompatible caveats collapse to the empty scope), expiry and max depth
    take the stricter bound.
    """

    resource = _intersect_resources(left.resource, right.resource)
    actions = left.actions & right.actions
    caveats = _merge_caveats(left.caveats, right.caveats)
    if caveats is None:
        return Scope(resource="", actions=set(), caveats={})
    return Scope(
        resource=resource,
        actions=actions,
        caveats=caveats,
        expires_at=_min_expiry(left.expires_at, right.expires_at),
        max_depth=_min_depth(left.max_depth, right.max_depth),
    )


def authorized(
    chain_of_scopes: Sequence[Scope | ChainLink],
    request: Request,
    now: float,
    revoked_set: Set[str] = frozenset(),
) -> bool:
    """Return the ground-truth authorization verdict for a request.

    ``chain_of_scopes`` is ordered root to leaf.  Plain :class:`Scope` entries
    carry no identifiers and can never match ``revoked_set``; use
    :class:`ChainLink` to attach a link's ``token_id`` (jti) and ``issuer_id``.
    A chain is authorized iff it is non-empty, no link identifier is revoked,
    every link satisfies its own max depth and expiry at ``now``, every child
    scope attenuates its parent, and the leaf scope allows the request.
    """

    if not chain_of_scopes:
        return False

    links = [
        entry if isinstance(entry, ChainLink) else ChainLink(scope=entry)
        for entry in chain_of_scopes
    ]

    for link in links:
        if link.token_id is not None and link.token_id in revoked_set:
            return False
        if link.issuer_id is not None and link.issuer_id in revoked_set:
            return False

    for index, link in enumerate(links):
        scope = link.scope
        if scope.max_depth is not None and index > scope.max_depth:
            return False
        if not _expiry_valid(scope.expires_at, now):
            return False
        if index > 0 and not is_subset(scope, links[index - 1].scope):
            return False

    return scope_allows_request(links[-1].scope, request, now)
