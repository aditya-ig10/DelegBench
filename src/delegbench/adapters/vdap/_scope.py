"""VDAP-local scope lattice and glob-aware containment.

VDAP implements its own subset check and must never import ``delegbench.oracle``.
The semantics match the frozen contract: hierarchical ``/``-separated resources
with ``*`` (within one segment) and ``**`` (zero or more whole segments),
caveats (``max_*`` / ``min_*`` numeric bounds, exact otherwise), half-open
expiry (``now < expires_at``) and root depth 0 with ``i <= max_depth``.

Containment is language inclusion decided by a finite-automaton product check,
so ``agents/alice`` is contained in ``agents/*`` and ``agents/*`` in
``agents/**`` while the reverse is false.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass
from typing import TypeGuard

from contracts.models import CaveatValue, Request, Scope
from pydantic import JsonValue

__all__ = [
    "caveats_narrower",
    "caveats_satisfied",
    "depth_valid",
    "expiry_narrower",
    "expiry_valid",
    "is_scope_subset",
    "normalize_resource",
    "resource_contains",
    "resource_matches",
    "scope_allows_request",
    "scope_from_dict",
    "scope_to_dict",
]

Symbol = str | None
_OTHER: Symbol = None


def normalize_resource(resource: str) -> tuple[str, ...]:
    """Split into normalized non-empty path segments."""

    return tuple(segment for segment in resource.split("/") if segment)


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
    builder: _NFABuilder,
    segment: str,
    non_slash: frozenset[Symbol],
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
        start = builder.new_state()
        accept = builder.new_state()
        return builder.build(start, accept)

    non_slash: frozenset[Symbol] = frozenset(literals | {_OTHER})
    tokens = _collapse_recursive(segments)
    count = len(tokens)

    # char states keyed by (segment-state position, consumed-any-segment)
    states: dict[tuple[int, bool], int] = {}
    for position in range(count + 1):
        states[(position, False)] = builder.new_state()
        states[(position, True)] = builder.new_state()

    def connect_label(source: int, label: str) -> int:
        if label == "**":
            frag_start = builder.new_state()
            frag_end = builder.new_state()
            builder.add_trans(frag_start, non_slash, frag_end)
            builder.add_trans(frag_end, non_slash, frag_end)
            builder.add_epsilon(source, frag_start)
            return frag_end
        frag_start, frag_end = _build_segment(builder, label, non_slash)
        builder.add_epsilon(source, frag_start)
        return frag_end

    for index, token in enumerate(tokens):
        if token == "**":
            builder.add_epsilon(states[(index, False)], states[(index + 1, False)])
            builder.add_epsilon(states[(index, True)], states[(index + 1, True)])
            transitions: list[tuple[int, int, str]] = [(index, index, "**")]
        else:
            transitions = [(index, index + 1, token)]
        for src, dst, label in transitions:
            end_false = connect_label(states[(src, False)], label)
            builder.add_epsilon(end_false, states[(dst, True)])
            slash_state = builder.new_state()
            builder.add_trans(states[(src, True)], {"/"}, slash_state)
            end_true = connect_label(slash_state, label)
            builder.add_epsilon(end_true, states[(dst, True)])

    return builder.build(states[(0, False)], states[(count, True)])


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
    """Return whether concrete resource ``concrete`` matches glob ``pattern``."""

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
            symbols.append(ch if ch in literals else _OTHER)

    states = _closure(nfa, frozenset({nfa.start}))
    for symbol in symbols:
        states = _closure(nfa, _move(nfa, states, symbol))
        if not states:
            return False
    return _accepting(nfa, states)


def resource_contains(child: str, parent: str) -> bool:
    """Return whether the language of ``child`` is a subset of ``parent``."""

    child_segments = normalize_resource(child)
    parent_segments = normalize_resource(parent)
    if not child_segments:
        return True
    if not parent_segments:
        return False

    literals = _collect_literals(child_segments) | _collect_literals(parent_segments)
    alphabet: list[Symbol] = [*sorted(literals), "/", _OTHER]
    child_nfa = _compile(child_segments, literals)
    parent_nfa = _compile(parent_segments, literals)
    child_start = _closure(child_nfa, frozenset({child_nfa.start}))
    parent_start = _closure(parent_nfa, frozenset({parent_nfa.start}))

    if _accepting(child_nfa, child_start) and not _accepting(parent_nfa, parent_start):
        return False

    seen: set[tuple[frozenset[int], frozenset[int]]] = {(child_start, parent_start)}
    stack: list[tuple[frozenset[int], frozenset[int]]] = [(child_start, parent_start)]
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
    """Return whether an expiry is still valid at ``now`` (strict ``now < expiry``)."""

    return _expiry_valid(expires_at, now)


def expiry_narrower(child: float | None, parent: float | None) -> bool:
    """Return whether ``child`` expiry is equal or stricter than ``parent``."""

    if parent is None:
        return True
    if child is None:
        return False
    if _is_nan(child):
        return True
    if _is_nan(parent):
        return False
    return child <= parent


def depth_valid(max_depth: int | None, index: int) -> bool:
    """Return whether link index ``index`` fits within ``max_depth``."""

    return max_depth is None or index <= max_depth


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
    """Return whether ``child`` caveats are at least as strict as ``parent``."""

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
    """Return whether request ``args`` satisfy every caveat."""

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


def is_scope_subset(child: Scope, parent: Scope) -> bool:
    """Return whether every request allowed by ``child`` is allowed by ``parent``."""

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
    if not expiry_narrower(child.expires_at, parent.expires_at):
        return False
    return _depth_narrower(child.max_depth, parent.max_depth)


def scope_allows_request(scope: Scope, request: Request) -> bool:
    """Return whether ``request`` is inside ``scope`` (action/resource/caveats)."""

    if request.action not in scope.actions:
        return False
    if not resource_matches(scope.resource, request.resource):
        return False
    return caveats_satisfied(scope.caveats, request.args)


def scope_to_dict(scope: Scope) -> dict[str, JsonValue]:
    """Canonical JSON-friendly scope representation."""

    actions: list[JsonValue] = [
        action.value for action in sorted(scope.actions, key=lambda item: item.value)
    ]
    caveats: dict[str, JsonValue] = {key: scope.caveats[key] for key in sorted(scope.caveats)}
    return {
        "resource": scope.resource,
        "actions": actions,
        "caveats": caveats,
        "expires_at": scope.expires_at,
        "max_depth": scope.max_depth,
    }


def scope_from_dict(value: object) -> Scope:
    """Parse a scope dict, raising ``ValueError`` on malformed input."""

    if not isinstance(value, dict):
        raise ValueError("scope must be an object")
    try:
        return Scope.model_validate(value)
    except Exception as exc:
        raise ValueError("malformed scope") from exc
