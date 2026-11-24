"""Shared helpers for VDAP tests (fixed clock, chain building, raw-token crafting)."""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any

from contracts.enums import Action
from contracts.models import AgentHandle, Request, Scope, Token

from delegbench.adapters.vdap import VdapAdapter


class FixedClock:
    """Deterministic injectable clock."""

    def __init__(self, now: float = 1000.0) -> None:
        self.t = float(now)

    def __call__(self) -> float:
        return self.t

    def set(self, now: float) -> None:
        self.t = float(now)

    def advance(self, delta: float) -> None:
        self.t += float(delta)


@dataclass
class Chain:
    adapter: VdapAdapter
    clock: FixedClock
    agents: list[AgentHandle]
    tokens: list[Token]
    scopes: list[Scope]

    @property
    def root_agent(self) -> AgentHandle:
        return self.agents[0]

    @property
    def root_token(self) -> Token:
        return self.tokens[0]

    def holder(self, depth: int) -> AgentHandle:
        return self.agents[depth]

    def token(self, depth: int) -> Token:
        return self.tokens[depth]


def make_adapter(
    suite: str = "ed25519",
    seed: int = 7,
    *,
    now: float = 1000.0,
    **kwargs: Any,
) -> tuple[VdapAdapter, FixedClock]:
    clock = FixedClock(now)
    adapter = VdapAdapter(clock=clock, **kwargs)
    adapter.setup(suite, seed)
    return adapter, clock


def root_scope(
    now: float = 1000.0,
    *,
    resource: str = "org/**",
    actions: set[Action] | None = None,
    max_amount: int = 100,
    expires_at: float | None = 4600.0,
    max_depth: int | None = 8,
) -> Scope:
    return Scope(
        resource=resource,
        actions={Action.READ, Action.WRITE} if actions is None else set(actions),
        caveats={"max_amount": max_amount, "region": "us"},
        expires_at=expires_at,
        max_depth=max_depth,
    )


def layer_segments(index: int) -> list[str]:
    """Nested resource path for the link at 0-based layer ``index``."""

    return ["org", "alice", *(f"l{d}" for d in range(2, index + 2))]


def leaf_resource(depth: int) -> str:
    if depth <= 0:
        return "org/item"
    return "/".join([*layer_segments(depth - 1), "item"])


def narrowed_scope(index: int, parent: Scope | None = None) -> Scope:
    parent = parent if parent is not None else root_scope()
    if parent.expires_at is not None:
        child_expiry: float | None = min(parent.expires_at, parent.expires_at - 60.0)
    else:
        child_expiry = None
    parent_max = parent.caveats.get("max_amount", 100)
    child_max = max(1, int(parent_max) - 5) if isinstance(parent_max, (int, float)) else 100
    return Scope(
        resource="/".join([*layer_segments(index), "**"]),
        actions={Action.READ},
        caveats={"max_amount": child_max, "region": "us"},
        expires_at=child_expiry,
        max_depth=parent.max_depth,
    )


def build_chain(
    adapter: VdapAdapter,
    depth: int,
    *,
    suite_name: str,
    seed: int = 7,
    clock: FixedClock | None = None,
    root: Scope | None = None,
) -> Chain:
    del seed
    clock = clock if clock is not None else FixedClock(1000.0)
    root = root if root is not None else root_scope(clock(), max_depth=max(depth, 4))
    root_agent = adapter.register_agent("root")
    agents = [root_agent]
    root_token = adapter.issue_root(root_agent, root)
    tokens = [root_token]
    scopes = [root]
    for index in range(1, depth + 1):
        child = adapter.register_agent(f"agent-{index}")
        scope = narrowed_scope(index - 1, scopes[-1])
        if root.max_depth is not None:
            scope = scope.model_copy(update={"max_depth": root.max_depth})
        token = adapter.delegate(agents[-1], tokens[-1], child, scope)
        agents.append(child)
        tokens.append(token)
        scopes.append(scope)
    assert all(token.suite == suite_name for token in tokens)
    return Chain(adapter=adapter, clock=clock, agents=agents, tokens=tokens, scopes=scopes)


def make_request(
    request_id: str = "req-1",
    *,
    resource: str = "org/alice/file",
    action: Action = Action.READ,
    args: dict[str, Any] | None = None,
    audience: str | None = None,
) -> Request:
    payload_args = {"amount": 10, "region": "us"} if args is None else args
    return Request(
        request_id=request_id,
        resource=resource,
        action=action,
        args=payload_args,
        audience=audience,
    )


def raw_links(adapter: VdapAdapter, tok: Token) -> list[dict[str, Any]]:
    _, links = adapter._raw_links_from_token(tok)
    return copy.deepcopy(links)


def token_from_raw_links(
    adapter: VdapAdapter,
    links: list[dict[str, Any]],
    suite: str | None = None,
) -> Token:
    return adapter._build_token(links, suite if suite is not None else adapter._suite)


def raw_token(
    adapter: VdapAdapter,
    links: list[dict[str, Any]],
    *,
    suite: str | None = None,
) -> Token:
    """Construct a Token envelope directly (no canonicalization/validation)."""

    return Token(
        system=adapter.name,
        suite=suite if suite is not None else adapter._suite,
        payload={
            "v": 1,
            "suite": suite if suite is not None else adapter._suite,
            "links": copy.deepcopy(links),
        },
    )


def resign_link(
    adapter: VdapAdapter,
    link: dict[str, Any],
    signer_id: str,
    **changes: Any,
) -> dict[str, Any]:
    fields = {key: value for key, value in link.items() if key != "sig"}
    fields.update(changes)
    return adapter._sign_link(signer_id, fields)


def fresh_request(chain: Chain, suffix: str, **kwargs: Any) -> Request:
    depth = len(chain.tokens) - 1
    kwargs.setdefault("resource", leaf_resource(depth))
    return make_request(f"req-{suffix}", **kwargs)
