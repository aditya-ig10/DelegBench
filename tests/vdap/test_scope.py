"""Unit tests for VDAP's own scope lattice (no oracle imports)."""

from __future__ import annotations

import math

import pytest
from contracts.enums import Action
from contracts.models import Request, Scope

from delegbench.adapters.vdap._scope import (
    caveats_narrower,
    caveats_satisfied,
    depth_valid,
    expiry_narrower,
    expiry_valid,
    is_scope_subset,
    normalize_resource,
    resource_contains,
    resource_matches,
    scope_allows_request,
    scope_from_dict,
    scope_to_dict,
)


def test_normalize_resource() -> None:
    assert normalize_resource("//org//alice/") == ("org", "alice")
    assert normalize_resource("") == ()
    assert normalize_resource("///") == ()
    assert normalize_resource("org") == ("org",)


@pytest.mark.parametrize(
    ("pattern", "concrete", "expected"),
    [
        ("org/**", "org", True),
        ("org/**", "org/alice", True),
        ("org/**", "org/alice/file", True),
        ("org/**", "public/x", False),
        ("org/*", "org/alice", True),
        ("org/*", "org/alice/file", False),
        ("**", "a/b/c", True),
        ("a/**/**", "a/b/c", True),
        ("org/alice", "org/alice", True),
        ("org/alice", "org/alice/", True),
        ("org/alice", "org/alice/x", False),
        ("a/b*", "a/b", True),
        ("a/b*", "a/bc", True),
        ("a/b*", "a/c", False),
        ("a/*x", "a/yx", True),
        ("a/*x", "a/y", False),
        ("a/?", "a/?", True),
        ("a/?", "a/b", False),
        ("", "org", False),
        ("org", "", False),
    ],
)
def test_resource_matches(pattern: str, concrete: str, expected: bool) -> None:
    assert resource_matches(pattern, concrete) is expected


@pytest.mark.parametrize(
    ("child", "parent", "expected"),
    [
        ("org/alice", "org/*", True),
        ("org/alice", "org/**", True),
        ("org/*", "org/**", True),
        ("org/**", "org/*", False),
        ("org/*", "org/alice", False),
        ("org/alice/x", "org/*", False),
        ("org/a/*/c", "org/**", True),
        ("org/a/*", "org/a/b*", False),
        ("org/a/b*", "org/a/*", True),
        ("public/x", "org/**", False),
        ("org/**", "**", True),
        ("a/**/**", "a/**", True),
        ("", "org/**", True),
        ("org/**", "", False),
        ("", "", True),
    ],
)
def test_resource_contains(child: str, parent: str, expected: bool) -> None:
    assert resource_contains(child, parent) is expected


def test_expiry_helpers() -> None:
    assert expiry_valid(None, 100.0) is True
    assert expiry_valid(100.0, 99.9) is True
    assert expiry_valid(100.0, 100.0) is False
    assert expiry_valid(math.nan, 1.0) is False
    assert expiry_valid(100.0, math.nan) is False

    assert expiry_narrower(None, None) is True
    assert expiry_narrower(None, 100.0) is False
    assert expiry_narrower(50.0, 100.0) is True
    assert expiry_narrower(100.0, 100.0) is True
    assert expiry_narrower(100.0, None) is True
    assert expiry_narrower(math.nan, 100.0) is True
    assert expiry_narrower(50.0, math.nan) is False


def test_depth_valid() -> None:
    assert depth_valid(None, 10) is True
    assert depth_valid(3, 3) is True
    assert depth_valid(3, 4) is False


def test_caveats_narrower_semantics() -> None:
    assert caveats_narrower({"max_x": 5}, {"max_x": 10}) is True
    assert caveats_narrower({"max_x": 11}, {"max_x": 10}) is False
    assert caveats_narrower({"min_x": 10}, {"min_x": 5}) is True
    assert caveats_narrower({"min_x": 4}, {"min_x": 5}) is False
    assert caveats_narrower({"tag": "a"}, {"tag": "a"}) is True
    assert caveats_narrower({"tag": "b"}, {"tag": "a"}) is False
    assert caveats_narrower({"tag": 1}, {"tag": "a"}) is False
    assert caveats_narrower({"flag": True}, {"flag": True}) is True
    assert caveats_narrower({"flag": 1}, {"flag": True}) is False
    assert caveats_narrower({"flag": True}, {"flag": 1}) is False
    assert caveats_narrower({"amount": 2}, {"amount": 2}) is True
    assert caveats_narrower({"amount": 3}, {"amount": 2}) is False
    assert caveats_narrower({"x": 1}, {}) is True
    assert caveats_narrower({}, {"x": 1}) is False
    assert caveats_narrower({"max_x": math.nan}, {"max_x": math.nan}) is True
    assert caveats_narrower({"max_x": 1.0}, {"max_x": math.nan}) is False
    assert caveats_narrower({"tag": math.nan}, {"tag": math.nan}) is True
    assert caveats_narrower({"max_x": "1"}, {"max_x": 1}) is False
    assert caveats_narrower({"tag": 1}, {"tag": math.nan}) is False


def test_caveats_satisfied_semantics() -> None:
    assert caveats_satisfied({}, {}) is True
    assert caveats_satisfied({"max_amount": 10}, {"amount": 10}) is True
    assert caveats_satisfied({"max_amount": 10}, {"amount": 11}) is False
    assert caveats_satisfied({"min_amount": 10}, {"amount": 10}) is True
    assert caveats_satisfied({"min_amount": 10}, {"amount": 9}) is False
    assert caveats_satisfied({"max_amount": 10}, {"amount": True}) is False
    assert caveats_satisfied({"max_amount": 10}, {"amount": "5"}) is False
    assert caveats_satisfied({"max_amount": 10}, {}) is False
    assert caveats_satisfied({"max_amount": math.nan}, {"amount": 1}) is False
    assert caveats_satisfied({"max_amount": 10}, {"amount": math.nan}) is False
    assert caveats_satisfied({"region": "us"}, {"region": "us"}) is True
    assert caveats_satisfied({"region": "us"}, {"region": "eu"}) is False
    assert caveats_satisfied({"region": "us"}, {"region": 1}) is False
    assert caveats_satisfied({"flag": True}, {"flag": True}) is True
    assert caveats_satisfied({"flag": True}, {"flag": False}) is False
    assert caveats_satisfied({"flag": True}, {"flag": 1}) is False
    assert caveats_satisfied({"tag": 5}, {"tag": 5}) is True
    assert caveats_satisfied({"tag": 5}, {"tag": 6}) is False
    assert caveats_satisfied({"tag": 5}, {"tag": math.nan}) is False
    assert caveats_satisfied({"tag": 5}, {"tag": "5"}) is False


def _scope(**overrides: object) -> Scope:
    values: dict[str, object] = {
        "resource": "org/alice/**",
        "actions": {Action.READ},
        "caveats": {"max_amount": 50},
        "expires_at": 200.0,
        "max_depth": 3,
    }
    values.update(overrides)
    return Scope.model_validate(values)


def test_is_scope_subset_branches() -> None:
    parent = _scope(resource="org/**", actions={Action.READ, Action.WRITE}, max_depth=5)
    child = _scope()
    assert is_scope_subset(child, parent) is True
    # Empty child scope is always a subset; empty parent only accepts empty child.
    assert is_scope_subset(_scope(resource=""), parent) is True
    assert is_scope_subset(_scope(actions=set()), parent) is True
    assert is_scope_subset(_scope(resource="", actions=set()), _scope(resource="", actions=set()))
    assert is_scope_subset(child, _scope(actions=set())) is False
    # Actions widen.
    assert is_scope_subset(_scope(actions={Action.READ, Action.DELETE}), parent) is False
    # Resource not contained.
    assert is_scope_subset(_scope(resource="public/**"), parent) is False
    # Caveat relaxation.
    assert is_scope_subset(_scope(caveats={"max_amount": 100}), parent) is False
    # Expiry later.
    assert is_scope_subset(_scope(expires_at=300.0), parent) is False
    # Depth cap wider.
    assert is_scope_subset(_scope(max_depth=6), parent) is False
    # Parent depth None accepts any depth; child None not narrower than numeric.
    assert is_scope_subset(_scope(max_depth=None), _scope(max_depth=None)) is True
    assert is_scope_subset(_scope(max_depth=None), parent) is False
    # Expiry None child invalid when parent has expiry.
    assert is_scope_subset(_scope(expires_at=None), parent) is False


def test_scope_allows_request_branches() -> None:
    scope = _scope(
        resource="org/alice/**",
        actions={Action.READ, Action.WRITE},
        caveats={"max_amount": 100, "region": "us"},
    )
    good = Request(
        request_id="r",
        resource="org/alice/x",
        action=Action.READ,
        args={"amount": 5, "region": "us"},
    )
    assert scope_allows_request(scope, good) is True
    assert scope_allows_request(scope, good.model_copy(update={"action": Action.DELETE})) is False
    assert scope_allows_request(scope, good.model_copy(update={"resource": "org/bob/x"})) is False
    assert (
        scope_allows_request(
            scope, good.model_copy(update={"args": {"amount": 500, "region": "us"}})
        )
        is False
    )


def test_scope_dict_round_trip_and_malformed() -> None:
    scope = _scope(
        resource="org/alice/**",
        actions={Action.WRITE, Action.READ},
        caveats={"max_amount": 50, "region": "us"},
    )
    data = scope_to_dict(scope)
    assert data["actions"] == ["read", "write"]
    assert data["caveats"] == {"max_amount": 50, "region": "us"}
    assert scope_from_dict(data) == scope
    with pytest.raises(ValueError, match="scope must be an object"):
        scope_from_dict([])
    with pytest.raises(ValueError, match="malformed scope"):
        scope_from_dict({"resource": "x"})
