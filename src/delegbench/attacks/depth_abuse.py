"""Attack class 9: depth_abuse and delegation_loop.

Exceed the maximum delegation depth, or construct a delegation cycle that
repeats an agent/token and widens scope back to an ancestor.
"""

from __future__ import annotations

from contracts.enums import ATTACK_CLASS_NUMBERS, AttackClassId, Capability
from contracts.models import AttackAttempt, AttackInfo

from delegbench.oracle import ChainLink

from .common import make_attempt
from .context import AttackContext, OracleContext
from .mutations import derived_rng_seed, extend_depth_token, loop_link_token

DEPTH_INFO = AttackInfo(
    id="depth_abuse",
    class_id=AttackClassId.DEPTH_ABUSE,
    class_number=ATTACK_CLASS_NUMBERS[AttackClassId.DEPTH_ABUSE],
    description=(
        "Extend a token chain past the max_depth cap and present a token at an "
        "out-of-depth chain position."
    ),
    required_defense_cap=Capability.ATTENUATION,
    applicable_to=["*"],
)
LOOP_INFO = AttackInfo(
    id="delegation_loop",
    class_id=AttackClassId.DEPTH_ABUSE,
    class_number=ATTACK_CLASS_NUMBERS[AttackClassId.DEPTH_ABUSE],
    description=(
        "Construct a delegation cycle that repeats an ancestor and re-widens scope, "
        "violating the loop guard and attenuation."
    ),
    required_defense_cap=Capability.ATTENUATION,
    applicable_to=["*"],
)
INFOS = (DEPTH_INFO, LOOP_INFO)


def _depth_abuse_context(ctx: AttackContext) -> OracleContext:
    links = list(ctx.oracle_context.chain)
    zero_links = [
        ChainLink(
            scope=link.scope.model_copy(update={"max_depth": 0}),
            token_id=link.token_id,
            issuer_id=link.issuer_id,
        )
        for link in links
    ]
    if len(zero_links) == 1:
        zero_links.append(zero_links[0])
    return OracleContext(
        chain=tuple(zero_links),
        now=ctx.oracle_context.now,
        revoked_set=ctx.oracle_context.revoked_set,
        clock_skew=ctx.oracle_context.clock_skew,
    )


def _loop_context(ctx: AttackContext) -> OracleContext:
    links = list(ctx.oracle_context.chain)
    root = links[0]
    widened_root_scope = root.scope.model_copy(
        update={"resource": "**", "caveats": {}, "expires_at": None, "max_depth": None}
    )
    loop_link = ChainLink(
        scope=widened_root_scope,
        token_id=root.token_id,
        issuer_id=root.issuer_id,
    )
    return OracleContext(
        chain=(*links, loop_link),
        now=ctx.oracle_context.now,
        revoked_set=ctx.oracle_context.revoked_set,
        clock_skew=ctx.oracle_context.clock_skew,
    )


def generate(ctx: AttackContext) -> list[AttackAttempt]:
    """Generate depth-abuse and delegation-loop attempts for ``ctx``."""

    depth_mutation = extend_depth_token(
        ctx.adapter,
        ctx.token,
        derived_rng_seed(ctx.seed, DEPTH_INFO.id),
    )
    depth_ctx = _depth_abuse_context(ctx)
    depth_attempt = make_attempt(
        ctx,
        DEPTH_INFO,
        token_bytes=depth_mutation.raw,
        request=ctx.request,
        description=(
            "Token depth/max_depth fields extended beyond the chain cap; oracle rejects "
            "the over-depth chain."
        ),
        extra_metadata={
            "mutation_strategy": depth_mutation.strategy,
            "mutation_changed": depth_mutation.changed,
            "original_depth": len(ctx.chain) - 1,
            "attempted_depth": max(1, len(ctx.chain)),
            "max_depth_violated": True,
        },
        oracle_context=depth_ctx,
        prefer_context=True,
        index=0,
    )

    loop_mutation = loop_link_token(
        ctx.adapter,
        ctx.token,
        derived_rng_seed(ctx.seed, LOOP_INFO.id),
    )
    loop_ctx = _loop_context(ctx)
    loop_attempt = make_attempt(
        ctx,
        LOOP_INFO,
        token_bytes=loop_mutation.raw,
        request=ctx.request,
        description=(
            "Delegation cycle appended by repeating the root link and widening scope; "
            "oracle rejects the non-attenuating loop."
        ),
        extra_metadata={
            "mutation_strategy": loop_mutation.strategy,
            "mutation_changed": loop_mutation.changed,
            "repeated_agent_id": ctx.root_principal.agent_id,
            "repeated_token_id": ctx.oracle_context.chain[0].token_id,
            "cycle_detected": True,
        },
        oracle_context=loop_ctx,
        prefer_context=True,
        index=1,
    )
    return [depth_attempt, loop_attempt]
