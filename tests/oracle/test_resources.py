"""Deterministic edge cases for glob-aware resource containment."""

import pytest

from delegbench.oracle import normalize_resource, resource_contains, resource_matches


def test_normalize_resource_strips_and_collapses_separators() -> None:
    assert normalize_resource("/agents//alice/") == ("agents", "alice")
    assert normalize_resource("/") == ()
    assert normalize_resource("") == ()
    assert normalize_resource("a/b") == ("a", "b")


@pytest.mark.parametrize(
    ("pattern", "concrete", "expected"),
    [
        ("agents/alice", "agents/alice", True),
        ("agents/alice", "agents/bob", False),
        ("agents/alice", "agents/alice/calendar", False),
        ("agents/alice/calendar", "agents/alice", False),
        ("agents/*", "agents/alice", True),
        ("agents/*", "agents/alice/calendar", False),
        ("agents/**", "agents", True),
        ("agents/**", "agents/alice", True),
        ("agents/**", "agents/alice/calendar", True),
        ("agents/**", "agency/alice", False),
        ("a/**/b", "a/b", True),
        ("a/**/b", "a/x/b", True),
        ("a/**/b", "a/x/y/b", True),
        ("a/**/b", "a/x/y/c", False),
        ("**/b", "b", True),
        ("**/b", "x/y/b", True),
        ("**", "anything", True),
        ("**", "a/b/c", True),
        ("*", "alice", True),
        ("*", "alice/calendar", False),
        ("a*b", "ab", True),
        ("a*b", "axxxb", True),
        ("a*b", "axxxc", False),
        ("doc-*", "doc-1", True),
        ("doc-*", "docs", False),
        ("a?b", "a?b", True),
        ("a?b", "axb", False),
        ("/agents//alice/", "agents/alice", True),
        ("agents/alice", "/agents//alice/", True),
        ("", "", False),
        ("", "agents", False),
        ("agents", "", False),
        ("agents/**/**", "agents/alice", True),
        ("***", "anything", True),
    ],
)
def test_resource_matches_known_cases(pattern: str, concrete: str, expected: bool) -> None:
    assert resource_matches(pattern, concrete) is expected


@pytest.mark.parametrize(
    ("child", "parent", "expected"),
    [
        ("agents/alice", "agents/alice", True),
        ("agents/alice", "agents/*", True),
        ("agents/*", "agents/alice", False),
        ("agents/*", "agents/**", True),
        ("agents/**", "agents/*", False),
        ("agents", "agents/**", True),
        ("agents/**", "agents", False),
        ("agents/alice/calendar", "agents/**", True),
        ("a/**/b", "a/**/b", True),
        ("a/b", "a/**/b", True),
        ("a/x/y/b", "a/**/b", True),
        ("a/**/b", "a/**", True),
        ("a/*/b", "a/**/b", True),
        ("a/**/b", "a/*/b", False),
        ("a/b", "a/*/b", False),
        ("a*/b", "a/b", False),
        ("a/b", "a*/b", True),
        ("*", "**", True),
        ("**", "*", False),
        ("**/b", "a/**", False),
        ("a/b", "**/b", True),
        ("a/b/c", "**/b", False),
        ("x/yz", "**/y*", True),
        ("x/yz", "*/y*", True),
        ("x/a/z", "*/y*", False),
        ("", "agents/**", True),
        ("agents/**", "", False),
        ("", "", True),
        ("a?b", "a?b", True),
        ("axb", "a?b", False),
        ("a?b", "*", True),
    ],
)
def test_resource_contains_known_cases(child: str, parent: str, expected: bool) -> None:
    assert resource_contains(child, parent) is expected


def test_trailing_recursive_wildcard_includes_base_path() -> None:
    assert resource_contains("agents/**", "agents/**")
    assert resource_matches("agents/**", "agents")
    assert not resource_matches("agents/*", "agents")
    assert resource_contains("agents/team/**", "agents/**")
    assert not resource_contains("agents/**", "agents/team/**")


def test_empty_scope_resource_is_subset_of_everything() -> None:
    for parent in ["agents", "agents/**", "*", "**/x", "a/b"]:
        assert resource_contains("", parent)
        assert not resource_contains(parent, "")


def test_containment_is_not_string_equality() -> None:
    assert "agents/alice" != "agents/*"
    assert resource_contains("agents/alice", "agents/*")
    assert resource_contains("a*/b", "a/b") is False
    assert resource_contains("a/b", "a*/b")
