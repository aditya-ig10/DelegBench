"""Independent brute-force oracle cross-check for generated workload labels.

This module deliberately does NOT import ``delegbench.oracle`` or any of its
subset helpers.  Every check below is a small, separate implementation of the
semantics documented in the oracle docstrings: whole-segment glob matching,
segment-language containment, caveat bounds, expiry, depth and attenuation.
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from functools import cache

from contracts.enums import Action, OracleLabel
from contracts.models import Scope

from delegbench.workloads import (
    Workload,
    WorkloadConfig,
    WorkloadInvocation,
    generate_preset,
    generate_workload,
)
from delegbench.workloads.models import EdgeCase


def _segments(resource: str) -> list[str]:
    return [seg for seg in resource.split("/") if seg]


def _resource_matches(pattern: str, concrete: str) -> bool:
    pat = _segments(pattern)
    concrete_segs = _segments(concrete)
    if not pat or not concrete_segs:
        return False

    @cache
    def match(p_idx: int, c_idx: int) -> bool:
        if p_idx == len(pat):
            return c_idx == len(concrete_segs)
        token = pat[p_idx]
        if token == "**":
            return match(p_idx + 1, c_idx) or (
                c_idx < len(concrete_segs) and match(p_idx, c_idx + 1)
            )
        if c_idx >= len(concrete_segs):
            return False
        if token == "*":
            return match(p_idx + 1, c_idx + 1)
        return token == concrete_segs[c_idx] and match(p_idx + 1, c_idx + 1)

    return match(0, 0)


def _closure(tokens: Sequence[str], states: frozenset[int]) -> frozenset[int]:
    result = set(states)
    changed = True
    while changed:
        changed = False
        for state in list(result):
            if state < len(tokens) and tokens[state] == "**" and state + 1 not in result:
                result.add(state + 1)
                changed = True
    return frozenset(result)


def _move(
    tokens: Sequence[str],
    states: frozenset[int],
    symbol: str,
) -> frozenset[int]:
    destinations: set[int] = set()
    for state in states:
        if state >= len(tokens):
            continue
        token = tokens[state]
        if token == "**":
            destinations.add(state)
        elif token == "*" or token == symbol:
            destinations.add(state + 1)
    return _closure(tokens, frozenset(destinations))


def _accepts(tokens: Sequence[str], states: frozenset[int]) -> bool:
    return len(tokens) in states


def _resource_contains(child: str, parent: str) -> bool:
    child_tokens = tuple(_segments(child))
    parent_tokens = tuple(_segments(parent))
    if not child_tokens:
        return True
    if not parent_tokens:
        return False
    literals = {tok for tok in (*child_tokens, *parent_tokens) if tok not in {"*", "**"}}
    alphabet = [*sorted(literals), "__fresh_segment__"]
    start = (
        _closure(child_tokens, frozenset({0})),
        _closure(parent_tokens, frozenset({0})),
    )
    if _accepts(child_tokens, start[0]) and not _accepts(parent_tokens, start[1]):
        return False
    seen = {start}
    stack = [start]
    while stack:
        child_states, parent_states = stack.pop()
        for symbol in alphabet:
            next_child = _move(child_tokens, child_states, symbol)
            if not next_child:
                continue
            next_parent = _move(parent_tokens, parent_states, symbol)
            if _accepts(child_tokens, next_child) and not _accepts(parent_tokens, next_parent):
                return False
            key = (next_child, next_parent)
            if key not in seen:
                seen.add(key)
                stack.append(key)
    return True


def _is_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _caveat_value_narrower(key: str, child: object, parent: object) -> bool:
    if isinstance(parent, bool):
        return isinstance(child, bool) and child == parent
    if isinstance(parent, str):
        return isinstance(child, str) and child == parent
    if _is_number(parent):
        if not _is_number(child):
            return False
        child_num = float(child)  # type: ignore[arg-type]
        parent_num = float(parent)  # type: ignore[arg-type]
        if math.isnan(child_num) or math.isnan(parent_num):
            return math.isnan(child_num) and math.isnan(parent_num)
        if key.startswith("max_"):
            return child_num <= parent_num
        if key.startswith("min_"):
            return child_num >= parent_num
        return child_num == parent_num
    return False


def _caveats_narrower(child: Mapping[str, object], parent: Mapping[str, object]) -> bool:
    for key, parent_value in parent.items():
        if key not in child:
            return False
        if not _caveat_value_narrower(key, child[key], parent_value):
            return False
    return True


def _arg_matches_caveat(key: str, bound: object, value: object) -> bool:
    if key.startswith(("max_", "min_")):
        if not _is_number(bound) or not _is_number(value):
            return False
        bound_num = float(bound)  # type: ignore[arg-type]
        value_num = float(value)  # type: ignore[arg-type]
        if math.isnan(bound_num) or math.isnan(value_num):
            return False
        if key.startswith("max_"):
            return value_num <= bound_num
        return value_num >= bound_num
    if isinstance(bound, bool):
        return isinstance(value, bool) and value == bound
    if isinstance(bound, str):
        return isinstance(value, str) and value == bound
    if _is_number(bound):
        return _is_number(value) and float(value) == float(bound)  # type: ignore[arg-type]
    return False


def _caveats_satisfied(caveats: Mapping[str, object], args: Mapping[str, object]) -> bool:
    for key, bound in caveats.items():
        arg_key = key.split("_", 1)[1] if key.startswith(("max_", "min_")) else key
        if arg_key not in args:
            return False
        if not _arg_matches_caveat(key, bound, args[arg_key]):
            return False
    return True


def _expiry_valid(expires_at: float | None, now: float) -> bool:
    if expires_at is None:
        return True
    return now < expires_at


def _subset(child: Scope, parent: Scope) -> bool:
    child_empty = not _segments(child.resource) or not child.actions
    parent_empty = not _segments(parent.resource) or not parent.actions
    if child_empty:
        return True
    if parent_empty:
        return False
    if not child.actions <= parent.actions:
        return False
    if not _resource_contains(child.resource, parent.resource):
        return False
    if not _caveats_narrower(dict(child.caveats), dict(parent.caveats)):
        return False
    if parent.expires_at is not None:
        if child.expires_at is None:
            return False
        if child.expires_at > parent.expires_at:
            return False
    if parent.max_depth is not None:
        if child.max_depth is None:
            return False
        if child.max_depth > parent.max_depth:
            return False
    return True


def brute_force_authorized(invocation: WorkloadInvocation) -> bool:
    chain = invocation.chain_scopes
    if not chain:
        return False
    revoked = set(invocation.revoked_set)
    for token_id, issuer_id in zip(
        invocation.chain_link_ids, invocation.chain_issuer_ids, strict=True
    ):
        if token_id in revoked or issuer_id in revoked:
            return False
    for index, scope in enumerate(chain):
        if scope.max_depth is not None and index > scope.max_depth:
            return False
        if not _expiry_valid(scope.expires_at, invocation.now):
            return False
        if index > 0 and not _subset(scope, chain[index - 1]):
            return False
    leaf = chain[-1]
    request = invocation.request
    if request.action not in leaf.actions:
        return False
    if not _resource_matches(leaf.resource, request.resource):
        return False
    if not _caveats_satisfied(dict(leaf.caveats), dict(request.args)):
        return False
    return _expiry_valid(leaf.expires_at, invocation.now)


def _check_workload(workload: Workload) -> None:
    authorized = 0
    unauthorized = 0
    for invocation in workload.invocations:
        expected = brute_force_authorized(invocation)
        actual = invocation.oracle_label == OracleLabel.AUTHORIZED
        assert actual == expected, (
            f"{invocation.invocation_id} {invocation.workload_case}: "
            f"oracle={invocation.oracle_label} brute={expected}"
        )
        if expected:
            authorized += 1
            assert invocation.workload_case != "unauthorized_depth_exceeded"
        else:
            unauthorized += 1
            if invocation.edge_case is not None:
                raise AssertionError(
                    f"edge invocation {invocation.invocation_id} labelled unauthorized"
                )
    assert authorized == workload.stats.authorized_count
    assert unauthorized == workload.stats.unauthorized_count
    assert authorized + unauthorized == len(workload.invocations)


def test_brute_force_helpers_match_documented_edge_semantics() -> None:
    assert _resource_matches("org/**", "org")
    assert _resource_matches("org/**", "org/a/b")
    assert not _resource_matches("org/*/**", "org")
    assert _resource_matches("org/*/**", "org/a")
    assert _resource_contains("org/a/**", "org/**")
    assert _resource_contains("org/*/**", "org/**")
    assert _resource_contains("org/a/**", "org/*/**")
    assert not _resource_contains("org/*/**", "org/a/**")
    assert _resource_contains("", "org/**")
    assert not _resource_contains("org/**", "")


def test_oracle_labels_match_bruteforce_for_standard_presets() -> None:
    for seed in (1, 2, 3):
        _check_workload(generate_preset("standard", seed))


def test_oracle_labels_match_bruteforce_across_strategies_and_presets() -> None:
    for preset in ("quick", "full"):
        _check_workload(generate_preset(preset, 1))
    for strategy in ("uniform", "skewed", "adversarially_tight"):
        config = WorkloadConfig(
            seed=7,
            depth=5,
            fan_out=4,
            narrowing_strategy=strategy,
            max_nodes=40,
        )
        _check_workload(generate_workload(config))
        extreme = WorkloadConfig(
            seed=11,
            depth=8,
            fan_out=10,
            narrowing_strategy=strategy,
            max_nodes=40,
        )
        _check_workload(generate_workload(extreme))


def test_oracle_labels_match_bruteforce_for_all_edge_cases() -> None:
    workload = generate_preset("standard", 1)
    by_case: dict[EdgeCase, list[WorkloadInvocation]] = {}
    for invocation in workload.invocations:
        if invocation.edge_case is not None:
            by_case.setdefault(invocation.edge_case, []).append(invocation)
    assert set(by_case) == set(EdgeCase)
    for invocations in by_case.values():
        for invocation in invocations:
            assert brute_force_authorized(invocation)
            assert invocation.oracle_label == OracleLabel.AUTHORIZED


def test_bruteforce_catches_synthetic_violations() -> None:
    workload = generate_preset("quick", 1)
    base = next(inv for inv in workload.invocations if inv.oracle_label == OracleLabel.AUTHORIZED)
    # Wrong action outside the leaf scope must be unauthorized.
    leaf = base.chain_scopes[-1]
    outside_action = next(Action for Action in Action if Action not in leaf.actions)
    bad_action = base.model_copy(
        update={"request": base.request.model_copy(update={"action": outside_action})}
    )
    assert not brute_force_authorized(bad_action)
    # Leaf scope allows the original request.
    assert brute_force_authorized(base)
