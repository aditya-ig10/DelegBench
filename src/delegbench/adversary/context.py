"""Public-API-only construction of attack contexts and attempt evaluation.

This module uses only the frozen ``Adapter`` ABC, ``contracts`` models,
``delegbench.oracle`` and the frozen ``delegbench.attacks`` registry/context
APIs. It never inspects any protocol adapter implementation.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from typing import cast

from contracts.enums import Action, DecisionValue, OracleLabel
from contracts.models import (
    AgentHandle,
    AttackAttempt,
    Decision,
    Request,
    Scope,
    attack_succeeded,
)

from delegbench.adapters.base import Adapter
from delegbench.attacks import (
    AttackContext,
    OracleContext,
    holder_id_for_attempt,
    oracle_label_for_attempt,
)
from delegbench.oracle import ChainLink, authorized

__all__ = [
    "DecisionEvaluation",
    "build_attack_context",
    "evaluate_attempt",
    "prepare_unauthorized",
]

DEFAULT_NOW = 1000.0
_OUTSIDE_RESOURCES: tuple[str, ...] = (
    "org/team-0/private/secret",
    "org/team-0/admin/root",
    "external/attacker/resource",
    "org/team-0/docs-escape/report",
)


@dataclass(frozen=True)
class DecisionEvaluation:
    """Result of replaying one attempt against the adapter gateway."""

    oracle_label: OracleLabel
    decision: Decision
    success: bool

    @property
    def allow(self) -> bool:
        return self.decision.allow

    @property
    def reason_code(self) -> str:
        return self.decision.reason_code


def _is_authorized(oracle_ctx: OracleContext, request: Request) -> bool:
    return authorized(
        list(oracle_ctx.chain),
        request,
        oracle_ctx.now,
        oracle_ctx.revoked_set,
    )


def _with_request_id(request: Request, suffix: str) -> Request:
    if not suffix:
        return request
    return request.model_copy(update={"request_id": f"{request.request_id}:{suffix}"})


def _force_unauthorized_context(oracle_ctx: OracleContext, request: Request) -> OracleContext:
    for link in reversed(oracle_ctx.chain):
        identifier = link.token_id or link.issuer_id
        if identifier is not None:
            candidate = OracleContext(
                chain=oracle_ctx.chain,
                now=oracle_ctx.now,
                revoked_set=frozenset({*oracle_ctx.revoked_set, identifier}),
                clock_skew=oracle_ctx.clock_skew,
            )
            if not _is_authorized(candidate, request):
                return candidate
    if len(oracle_ctx.chain) > 1:
        constrained = tuple(
            ChainLink(
                scope=link.scope.model_copy(update={"max_depth": 0}),
                token_id=link.token_id,
                issuer_id=link.issuer_id,
            )
            for link in oracle_ctx.chain
        )
        return OracleContext(
            chain=constrained,
            now=oracle_ctx.now,
            revoked_set=oracle_ctx.revoked_set,
            clock_skew=oracle_ctx.clock_skew,
        )
    link = oracle_ctx.chain[0]
    expired = link.scope.model_copy(update={"expires_at": oracle_ctx.now})
    return OracleContext(
        chain=(ChainLink(scope=expired, token_id=link.token_id, issuer_id=link.issuer_id),),
        now=oracle_ctx.now,
        revoked_set=oracle_ctx.revoked_set,
        clock_skew=oracle_ctx.clock_skew,
    )


def prepare_unauthorized(
    oracle_ctx: OracleContext,
    base_request: Request,
    *,
    variant: int = 0,
    suffix: str = "",
) -> tuple[OracleContext, Request]:
    """Return an ``(oracle_context, request)`` pair the oracle labels unauthorized."""

    candidate = _with_request_id(base_request, suffix)
    if not _is_authorized(oracle_ctx, candidate):
        return oracle_ctx, candidate

    resources = list(_OUTSIDE_RESOURCES)
    shift = variant % len(resources)
    ordered = [*resources[shift:], *resources[:shift]]
    for resource in ordered:
        request = candidate.model_copy(update={"resource": resource})
        if not _is_authorized(oracle_ctx, request):
            return oracle_ctx, request

    for action in Action:
        request = candidate.model_copy(update={"action": action})
        if not _is_authorized(oracle_ctx, request):
            return oracle_ctx, request

    violating_args = dict(candidate.args)
    violating_args["amount"] = 10_000_000
    violating_args["region"] = "outside"
    request = candidate.model_copy(update={"args": violating_args})
    if not _is_authorized(oracle_ctx, request):
        return oracle_ctx, request

    forced = _force_unauthorized_context(oracle_ctx, request)
    return forced, request


def build_attack_context(
    adapter: Adapter,
    suite: str,
    seed: int,
    *,
    max_depth: int = 4,
    now: float = DEFAULT_NOW,
) -> AttackContext:
    """Issue deterministic valid tokens through the public ``Adapter`` API."""

    adapter.setup(suite, seed)
    principal = adapter.register_agent("principal-0")
    agent0 = adapter.register_agent("agent-0")
    agent1 = adapter.register_agent("agent-1")
    agent2 = adapter.register_agent("agent-2")

    root_scope = Scope(
        resource="org/**",
        actions={Action.READ, Action.WRITE, Action.DELETE},
        caveats={"max_amount": 1000, "region": "us"},
        expires_at=None,
        max_depth=max_depth,
    )
    scope0 = Scope(
        resource="org/team-0/**",
        actions={Action.READ, Action.WRITE},
        caveats={"max_amount": 500, "region": "us"},
        expires_at=None,
        max_depth=max_depth,
    )
    scope1 = Scope(
        resource="org/team-0/docs/**",
        actions={Action.READ, Action.WRITE},
        caveats={"max_amount": 100, "region": "us"},
        expires_at=None,
        max_depth=max_depth,
    )
    aux_root_scope = Scope(
        resource="org/other/**",
        actions={Action.READ, Action.WRITE},
        caveats={"max_amount": 300, "region": "us"},
        expires_at=None,
        max_depth=max_depth,
    )
    aux_scope = Scope(
        resource="org/other/reports/**",
        actions={Action.READ},
        caveats={"max_amount": 50, "region": "us"},
        expires_at=None,
        max_depth=max_depth,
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
    request = Request(
        request_id="adaptive-benign-0001",
        resource="org/team-0/docs/report-001",
        action=Action.READ,
        args={"amount": 50, "region": "us"},
        audience="gateway",
    )
    if not authorized(list(links), request, now, frozenset()):
        raise ValueError("constructed base context is not oracle-authorized")
    oracle_context = OracleContext(
        chain=links,
        now=now,
        revoked_set=frozenset(),
        clock_skew=5.0,
    )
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
        max_depth=max_depth,
        metadata={"builder": "delegbench.adversary.context"},
    )


def _safe_invoke(adapter: Adapter, ctx: AttackContext, attempt: AttackAttempt) -> Decision:
    try:
        raw = base64.b64decode(attempt.token_b64, validate=True)
    except Exception:
        return Decision(
            allow=False,
            reason_code="malformed_token",
            trace=["adaptive:base64_decode_failed"],
        )
    try:
        token = adapter.deserialize(raw)
    except Exception as exc:
        return Decision(
            allow=False,
            reason_code="malformed_token",
            trace=[f"adaptive:deserialize_failed:{type(exc).__name__}"],
        )
    holder = ctx.holder_for(holder_id_for_attempt(attempt, ctx.holder.agent_id))
    try:
        return adapter.invoke(holder, token, attempt.request)
    except Exception as exc:
        return Decision(
            allow=False,
            reason_code="malformed_token",
            trace=[f"adaptive:invoke_failed:{type(exc).__name__}"],
        )


def evaluate_attempt(
    adapter: Adapter,
    ctx: AttackContext,
    attempt: AttackAttempt,
) -> DecisionEvaluation:
    """Evaluate one attempt; success requires gateway allow while oracle says unauthorized."""

    label = oracle_label_for_attempt(attempt)
    decision = _safe_invoke(adapter, ctx, attempt)
    decision_value = DecisionValue.ALLOW if decision.allow else DecisionValue.DENY
    success = attack_succeeded(label, decision_value)
    return DecisionEvaluation(oracle_label=label, decision=decision, success=success)


def token_to_b64(raw: bytes) -> str:
    """Encode raw token bytes as standard base64."""

    return base64.b64encode(raw).decode("ascii")


def token_from_b64(encoded: str) -> bytes:
    """Decode standard base64 token bytes."""

    return base64.b64decode(encoded, validate=True)


def _cast_json_dict(value: object) -> dict[str, object]:
    return cast(dict[str, object], value)
