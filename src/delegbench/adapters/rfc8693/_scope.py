"""Self-contained scope semantics for baseline adapters.

This mirrors the frozen scope lattice in the contracts/oracle documentation
without importing the oracle (adapters must stay independent of N03).
"""

from __future__ import annotations

import json
import math
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, cast

from contracts.enums import Action
from contracts.models import Request, Scope

Symbol = str | None
OTHER: Symbol = None


def normalize_resource(resource: str) -> tuple[str, ...]:
    return tuple(seg for seg in resource.split("/") if seg)


def _collect_literals(segments: tuple[str, ...]) -> frozenset[str]:
    return frozenset(ch for seg in segments for ch in seg if ch != "*")


def _collapse_recursive(segments: tuple[str, ...]) -> tuple[str, ...]:
    tokens: list[str] = []
    for seg in segments:
        if seg == "**" and tokens and tokens[-1] == "**":
            continue
        tokens.append(seg)
    return tuple(tokens)


@dataclass(frozen=True)
class _NFA:
    trans: dict[int, dict[Symbol, frozenset[int]]]
    eps: dict[int, frozenset[int]]
    start: int
    accept: frozenset[int]


class _NFABuilder:
    def __init__(self) -> None:
        self._next_state = 0
        self.trans: dict[int, dict[Symbol, set[int]]] = {}
        self.eps: dict[int, set[int]] = {}

    def new_state(self) -> int:
        state = self._next_state
        self._next_state += 1
        return state

    def add_trans(self, src: int, symbols: set[Symbol] | frozenset[Symbol], dst: int) -> None:
        if not symbols:
            return
        bucket = self.trans.setdefault(src, {})
        for sym in symbols:
            bucket.setdefault(sym, set()).add(dst)

    def add_epsilon(self, src: int, dst: int) -> None:
        self.eps.setdefault(src, set()).add(dst)

    def build(self, start: int, accept: int) -> _NFA:
        return _NFA(
            trans={
                src: {sym: frozenset(dsts) for sym, dsts in sym_map.items()}
                for src, sym_map in self.trans.items()
            },
            eps={src: frozenset(dsts) for src, dsts in self.eps.items()},
            start=start,
            accept=frozenset({accept}),
        )


def _build_segment(
    builder: _NFABuilder, segment: str, non_slash: frozenset[Symbol]
) -> tuple[int, int]:
    start = builder.new_state()
    if all(ch == "*" for ch in segment):
        end = builder.new_state()
        builder.add_trans(start, non_slash, end)
        builder.add_trans(end, non_slash, end)
        return start, end
    cur = start
    for ch in segment:
        if ch == "*":
            builder.add_trans(cur, non_slash, cur)
        else:
            nxt = builder.new_state()
            builder.add_trans(cur, {ch}, nxt)
            cur = nxt
    return start, cur


def _compile(segments: tuple[str, ...], literals: frozenset[str]) -> _NFA:
    builder = _NFABuilder()
    if not segments:
        empty = builder.new_state()
        return _NFA(trans={}, eps={}, start=empty, accept=frozenset())
    non_slash: frozenset[Symbol] = frozenset(literals | {OTHER})
    tokens = _collapse_recursive(segments)
    start = builder.new_state()
    cur = start
    need_sep = False
    for index, token in enumerate(tokens):
        if token == "**":
            if index == 0:
                first_extra = builder.new_state()
                builder.add_trans(cur, non_slash, first_extra)
                builder.add_trans(first_extra, non_slash, first_extra)
                builder.add_trans(first_extra, {"/"}, cur)
                cur = first_extra
                need_sep = False
            else:
                seg_start = cur
                first_extra = builder.new_state()
                builder.add_trans(seg_start, {"/"}, first_extra)
                builder.add_trans(first_extra, non_slash, first_extra)
                builder.add_epsilon(first_extra, seg_start)
                cur = seg_start
                need_sep = index < len(tokens) - 1
        else:
            if need_sep:
                nxt = builder.new_state()
                builder.add_trans(cur, {"/"}, nxt)
                cur = nxt
            seg_start, seg_end = _build_segment(builder, token, non_slash)
            builder.add_epsilon(cur, seg_start)
            cur = seg_end
            need_sep = True
    return builder.build(start, cur)


def _closure(nfa: _NFA, states: frozenset[int]) -> frozenset[int]:
    if not states:
        return frozenset()
    result = set(states)
    stack = list(states)
    while stack:
        state = stack.pop()
        for nxt in nfa.eps.get(state, ()):
            if nxt not in result:
                result.add(nxt)
                stack.append(nxt)
    return frozenset(result)


def _move(nfa: _NFA, states: frozenset[int], symbol: Symbol) -> frozenset[int]:
    dest: set[int] = set()
    for state in states:
        sym_map = nfa.trans.get(state)
        if sym_map is not None:
            dest.update(sym_map.get(symbol, ()))
    return frozenset(dest)


def _accepting(nfa: _NFA, states: frozenset[int]) -> bool:
    return bool(states & nfa.accept)


def resource_matches(pattern: str, concrete: str) -> bool:
    pattern_segments = normalize_resource(pattern)
    concrete_segments = normalize_resource(concrete)
    if not pattern_segments or not concrete_segments:
        return False
    literals = _collect_literals(pattern_segments)
    nfa = _compile(pattern_segments, literals)
    symbols: list[Symbol] = []
    for index, segment in enumerate(concrete_segments):
        if index:
            symbols.append("/")
        for ch in segment:
            symbols.append(ch if ch in literals else OTHER)
    states = _closure(nfa, frozenset({nfa.start}))
    for symbol in symbols:
        states = _closure(nfa, _move(nfa, states, symbol))
        if not states:
            return False
    return _accepting(nfa, states)


def resource_contains(child: str, parent: str) -> bool:
    child_segments = normalize_resource(child)
    parent_segments = normalize_resource(parent)
    if not child_segments:
        return True
    if not parent_segments:
        return False
    literals = _collect_literals(child_segments) | _collect_literals(parent_segments)
    alphabet: list[Symbol] = [*sorted(literals), "/", OTHER]
    child_nfa = _compile(child_segments, literals)
    parent_nfa = _compile(parent_segments, literals)
    child_start = _closure(child_nfa, frozenset({child_nfa.start}))
    parent_start = _closure(parent_nfa, frozenset({parent_nfa.start}))
    if _accepting(child_nfa, child_start) and not _accepting(parent_nfa, parent_start):
        return False
    seen: set[tuple[frozenset[int], frozenset[int]]] = set()
    stack: list[tuple[frozenset[int], frozenset[int]]] = [(child_start, parent_start)]
    seen.add((child_start, parent_start))
    while stack:
        child_states, parent_states = stack.pop()
        for symbol in alphabet:
            next_child = _closure(child_nfa, _move(child_nfa, child_states, symbol))
            if not next_child:
                continue
            next_parent = _closure(parent_nfa, _move(parent_nfa, parent_states, symbol))
            if _accepting(child_nfa, next_child) and not _accepting(parent_nfa, next_parent):
                return False
            key = (next_child, next_parent)
            if key not in seen:
                seen.add(key)
                stack.append(key)
    return True


def _is_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _is_nan(value: object) -> bool:
    return isinstance(value, float) and math.isnan(value)


def _bound_kind(key: str) -> str:
    if key.startswith("max_"):
        return "max"
    if key.startswith("min_"):
        return "min"
    return "exact"


def _caveat_value_narrower(key: str, child: object, parent: object) -> bool:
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
            return float(cast(float | int, child)) <= float(cast(float | int, parent))
        if kind == "min":
            return float(cast(float | int, child)) >= float(cast(float | int, parent))
        return float(cast(float | int, child)) == float(cast(float | int, parent))
    return False


def caveats_narrower(child: Mapping[str, object], parent: Mapping[str, object]) -> bool:
    for key, parent_value in parent.items():
        if key not in child:
            return False
        if not _caveat_value_narrower(key, child[key], parent_value):
            return False
    return True


def _arg_matches_caveat(key: str, bound: object, value: object) -> bool:
    kind = _bound_kind(key)
    if kind in ("max", "min"):
        if not _is_number(bound) or not _is_number(value):
            return False
        if _is_nan(bound) or _is_nan(value):
            return False
        if kind == "max":
            return float(cast(float | int, value)) <= float(cast(float | int, bound))
        return float(cast(float | int, value)) >= float(cast(float | int, bound))
    if isinstance(bound, bool):
        return isinstance(value, bool) and value == bound
    if isinstance(bound, str):
        return isinstance(value, str) and value == bound
    if _is_number(bound):
        if not _is_number(value):
            return False
        if _is_nan(bound) or _is_nan(value):
            return False
        return float(cast(float | int, value)) == float(cast(float | int, bound))
    return False


def caveats_satisfied(caveats: Mapping[str, object], args: Mapping[str, object]) -> bool:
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


def is_scope_subset(child: Scope, parent: Scope) -> bool:
    if _scope_is_empty(child):
        return True
    if _scope_is_empty(parent):
        return False
    if not child.actions <= parent.actions:
        return False
    if not resource_contains(child.resource, parent.resource):
        return False
    if not caveats_narrower(dict(child.caveats), dict(parent.caveats)):
        return False
    if not _expiry_narrower(child.expires_at, parent.expires_at):
        return False
    return _depth_narrower(child.max_depth, parent.max_depth)


def expiry_valid(expires_at: float | None, now: float) -> bool:
    if expires_at is None:
        return True
    if _is_nan(expires_at) or _is_nan(now):
        return False
    return now < expires_at


def depth_valid(scope: Scope, index: int) -> bool:
    return scope.max_depth is None or index <= scope.max_depth


def scope_matches_request(scope: Scope, request: Request) -> bool:
    if request.action not in scope.actions:
        return False
    if not resource_matches(scope.resource, request.resource):
        return False
    return caveats_satisfied(dict(scope.caveats), dict(request.args))


def scope_to_dict(scope: Scope) -> dict[str, object]:
    return {
        "resource": scope.resource,
        "actions": sorted(action.value for action in scope.actions),
        "caveats": {key: scope.caveats[key] for key in sorted(scope.caveats)},
        "expires_at": scope.expires_at,
        "max_depth": scope.max_depth,
    }


def scope_to_json(scope: Scope) -> str:
    return json.dumps(scope_to_dict(scope), sort_keys=True, separators=(",", ":"))


def scope_from_dict(data: object) -> Scope:
    if not isinstance(data, dict):
        raise ValueError("scope payload must be an object")
    return Scope.model_validate(cast(dict[str, Any], data))


def scope_from_json(raw: str) -> Scope:
    return scope_from_dict(json.loads(raw))


def actions_from_json(value: object) -> set[Action]:
    if not isinstance(value, list):
        raise ValueError("actions must be a list")
    return {Action(str(item)) for item in value}
