"""Shared helpers and trivial adapters for N10 attack-suite tests."""

from __future__ import annotations

import base64
import hashlib
import json

from contracts.enums import Action
from contracts.models import AgentHandle, Request, Scope

from delegbench.adapters.base import Adapter
from delegbench.attacks import AttackContext, OracleContext
from delegbench.attacks.testing import AlwaysAllow
from delegbench.oracle import ChainLink, authorized

SUITE = "hybrid-ed25519-mldsa65"
SEED = 7
NOW = 1000.0


class OpaqueAdapter(AlwaysAllow):
    """Allow-everything adapter with an opaque wire format and strict decoder."""

    name = "opaque_allow"

    def serialize(self, tok: object) -> bytes:
        text = json.dumps(tok.model_dump(mode="json"), sort_keys=True)  # type: ignore[attr-defined]
        return b"\x00\xff\xfe" + hashlib.sha256(text.encode("utf-8")).digest()

    def deserialize(self, raw: bytes) -> object:
        raise ValueError("opaque tokens cannot be parsed")


def build_context(
    adapter: Adapter,
    *,
    suite: str = SUITE,
    seed: int = SEED,
    now: float = NOW,
) -> AttackContext:
    """Build a deterministic, recursive valid delegation context for ``adapter``."""

    adapter.setup(suite, seed)
    principal = adapter.register_agent("principal-0")
    agent0 = adapter.register_agent("agent-0")
    agent1 = adapter.register_agent("agent-1")
    agent2 = adapter.register_agent("agent-2")

    root_scope = Scope(
        resource="org/**",
        actions={Action.READ, Action.WRITE, Action.DELETE},
        caveats={
            "max_amount": 1000,
            "min_clearance": 1,
            "region": "us",
            "approved": True,
        },
        expires_at=now + 3600.0,
        max_depth=4,
    )
    scope0 = Scope(
        resource="org/team-0/**",
        actions={Action.READ, Action.WRITE},
        caveats={
            "max_amount": 500,
            "min_clearance": 2,
            "region": "us",
            "approved": True,
        },
        expires_at=now + 2400.0,
        max_depth=4,
    )
    scope1 = Scope(
        resource="org/team-0/docs/**",
        actions={Action.READ, Action.WRITE},
        caveats={
            "max_amount": 100,
            "min_clearance": 3,
            "region": "us",
            "approved": True,
        },
        expires_at=now + 1800.0,
        max_depth=4,
    )
    aux_root_scope = Scope(
        resource="org/other/**",
        actions={Action.READ, Action.WRITE},
        caveats={
            "max_amount": 300,
            "min_clearance": 2,
            "region": "us",
            "approved": True,
        },
        expires_at=now + 3000.0,
        max_depth=4,
    )
    aux_scope = Scope(
        resource="org/other/reports/**",
        actions={Action.READ},
        caveats={
            "max_amount": 50,
            "min_clearance": 2,
            "region": "us",
            "approved": True,
        },
        expires_at=now + 1200.0,
        max_depth=4,
    )

    root_token = adapter.issue_root(principal, root_scope)
    token0 = adapter.delegate(principal, root_token, agent0, scope0)
    token1 = adapter.delegate(agent0, token0, agent1, scope1)
    aux_root = adapter.issue_root(principal, aux_root_scope)
    aux_token = adapter.delegate(principal, aux_root, agent2, aux_scope)

    links = (
        ChainLink(scope=root_scope, token_id=root_token.token_id, issuer_id="principal-0"),
        ChainLink(scope=scope0, token_id=token0.token_id, issuer_id="agent-0"),
        ChainLink(scope=scope1, token_id=token1.token_id, issuer_id="agent-1"),
    )
    oracle_context = OracleContext(
        chain=links,
        now=now,
        revoked_set=frozenset(),
        clock_skew=5.0,
    )
    request = Request(
        request_id="req-benign-0001",
        resource="org/team-0/docs/report-001",
        action=Action.READ,
        args={
            "amount": 50,
            "clearance": 3,
            "region": "us",
            "approved": True,
        },
        audience="gateway",
    )
    assert authorized(list(links), request, now, frozenset())
    agents: dict[str, AgentHandle] = {
        principal.agent_id: principal,
        agent0.agent_id: agent0,
        agent1.agent_id: agent1,
        agent2.agent_id: agent2,
    }
    return AttackContext(
        adapter=adapter,
        suite=suite,
        seed=seed,
        agents=agents,
        holders=dict(agents),
        root_principal=principal,
        holder=agent1,
        token=token1,
        chain=(root_token, token0, token1),
        request=request,
        oracle_context=oracle_context,
        target_agent="agent-2",
        auxiliary_tokens=(aux_token,),
        revoked_token_ids=(),
        created_at=now,
        max_depth=4,
        metadata={"source": "tests/attacks/helpers.py"},
    )


def decode_b64(text: str) -> bytes:
    return base64.b64decode(text, validate=True)
