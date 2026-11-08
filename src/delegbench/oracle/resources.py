"""Glob-aware resource containment for the DelegBench ground-truth oracle.

Semantics
---------
A resource is a hierarchical path of non-empty segments separated by ``/``.
Leading, trailing and repeated separators are ignored during normalization,
so ``"/a//b/"`` and ``"a/b"`` denote the same path.  An empty resource string
(normalizing to zero segments) denotes the *empty* resource language: it
matches no concrete resource at all.

A resource pattern uses the same segment syntax plus two wildcards:

* ``*`` inside a segment matches any sequence (possibly empty) of characters
  other than ``/``.  A segment that consists only of ``*`` characters matches
  any single non-empty segment.  Consecutive ``*`` inside a segment collapse
  to one.  Every other character, including ``?`` and ``[``, is literal.
* A segment that is exactly ``**`` matches zero or more whole segments.
  Thus ``agents/**`` matches ``agents`` and ``agents/a/b``, while
  ``a/**/b`` matches ``a/b`` and ``a/x/y/b``.  A lone ``**`` matches every
  concrete resource (one or more segments).

Containment is language inclusion: ``resource_contains(child, parent)`` is
true exactly when every concrete resource matched by ``child`` is also matched
by ``parent``.  It is decided with a finite-automaton product check, so it is
not simple string comparison.  The relation is a preorder (reflexive and
transitive); two different pattern strings may denote the same language, so
antisymmetry holds only up to language equality.
"""

from __future__ import annotations

from dataclasses import dataclass

Symbol = str | None
OTHER: Symbol = None

_NON_SLASH_SPECIAL: Symbol = OTHER


def normalize_resource(resource: str) -> tuple[str, ...]:
    """Split a resource or pattern into normalized non-empty segments."""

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
        empty = builder.new_state()
        return _NFA(trans={}, eps={}, start=empty, accept=frozenset())

    non_slash: frozenset[Symbol] = frozenset(literals | {_NON_SLASH_SPECIAL})
    tokens = _collapse_recursive(segments)
    start = builder.new_state()
    cur = start
    need_sep = False

    for index, token in enumerate(tokens):
        if token == "**":
            if index == 0 and len(tokens) == 1:
                first_extra = builder.new_state()
                builder.add_trans(cur, non_slash, first_extra)
                builder.add_trans(first_extra, non_slash, first_extra)
                builder.add_trans(first_extra, {"/"}, cur)
                cur = first_extra
                need_sep = False
            elif index == 0:
                first_extra = builder.new_state()
                builder.add_trans(cur, non_slash, first_extra)
                builder.add_trans(first_extra, non_slash, first_extra)
                builder.add_trans(first_extra, {"/"}, cur)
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
    """Return whether concrete resource path ``concrete`` is matched by ``pattern``.

    Both arguments are normalized first.  The empty pattern matches nothing
    and the empty concrete path is matched by nothing.
    """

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
    """Return whether the language of ``child`` is a subset of ``parent``.

    This is glob-aware: ``agents/alice`` is contained in ``agents/*``,
    ``agents/*`` is contained in ``agents/**``, and ``agents/**`` is not
    contained in ``agents/*``.  An empty child pattern denotes the empty
    language and is contained in every pattern; an empty parent contains only
    the empty child.
    """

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
