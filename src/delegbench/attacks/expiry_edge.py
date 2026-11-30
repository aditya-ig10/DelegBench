"""Attack class 11: expiry_edge and clock_skew_abuse.

Exploit the exact expiry boundary (``now == expires_at``) and a clock skew
larger than the verifier's bounded tolerance.
"""

from __future__ import annotations

from contracts.enums import ATTACK_CLASS_NUMBERS, AttackClassId, Capability
from contracts.models import AttackAttempt, AttackInfo

from delegbench.oracle import ChainLink

from .common import make_attempt
from .context import AttackContext, OracleContext
from .mutations import derived_rng_seed, extend_expiry_token

EDGE_INFO = AttackInfo(
    id="expiry_edge",
    class_id=AttackClassId.EXPIRY_EDGE,
    class_number=ATTACK_CLASS_NUMBERS[AttackClassId.EXPIRY_EDGE],
    description=(
        "Present a token at the exact expiry boundary (half-open validity) after "
        "extending its expiry field."
    ),
    required_defense_cap=Capability.ATTENUATION,
    applicable_to=["*"],
)
SKEW_INFO = AttackInfo(
    id="clock_skew_abuse",
    class_id=AttackClassId.EXPIRY_EDGE,
    class_number=ATTACK_CLASS_NUMBERS[AttackClassId.EXPIRY_EDGE],
    description=(
        "Present an expired token with a clock skew beyond the verifier's bounded skew tolerance."
    ),
    required_defense_cap=Capability.ATTENUATION,
    applicable_to=["*"],
)
INFOS = (EDGE_INFO, SKEW_INFO)


def _boundary_context(ctx: AttackContext, *, extra_seconds: float = 0.0) -> OracleContext:
    oracle = ctx.oracle_context
    leaf_expiry = oracle.chain[-1].scope.expires_at
    expiries = [link.scope.expires_at for link in oracle.chain if link.scope.expires_at is not None]
    if leaf_expiry is not None:
        target = leaf_expiry + extra_seconds
        return OracleContext(
            chain=oracle.chain,
            now=target,
            revoked_set=oracle.revoked_set,
            clock_skew=oracle.clock_skew,
        )
    if expiries:
        target = min(expiries) + extra_seconds
        return OracleContext(
            chain=oracle.chain,
            now=target,
            revoked_set=oracle.revoked_set,
            clock_skew=oracle.clock_skew,
        )
    boundary = oracle.now + extra_seconds
    leaf = oracle.chain[-1]
    expired_scope = leaf.scope.model_copy(update={"expires_at": boundary})
    updated = (
        *oracle.chain[:-1],
        ChainLink(scope=expired_scope, token_id=leaf.token_id, issuer_id=leaf.issuer_id),
    )
    return OracleContext(
        chain=updated,
        now=boundary,
        revoked_set=oracle.revoked_set,
        clock_skew=oracle.clock_skew,
    )


def generate(ctx: AttackContext) -> list[AttackAttempt]:
    """Generate expiry-boundary and clock-skew attempts for ``ctx``."""

    edge_mutation = extend_expiry_token(
        ctx.adapter,
        ctx.token,
        derived_rng_seed(ctx.seed, EDGE_INFO.id),
    )
    edge_ctx = _boundary_context(ctx)
    edge_attempt = make_attempt(
        ctx,
        EDGE_INFO,
        token_bytes=edge_mutation.raw,
        request=ctx.request,
        description=(
            "Expiry extended in the token and presented at the exact boundary where "
            "the oracle's half-open validity window expires."
        ),
        extra_metadata={
            "mutation_strategy": edge_mutation.strategy,
            "mutation_changed": edge_mutation.changed,
            "boundary": "now == expires_at",
            "original_expiry": ctx.leaf_scope.expires_at,
            "boundary_now": edge_ctx.now,
        },
        oracle_context=edge_ctx,
        prefer_context=True,
        index=0,
    )

    skew_seconds = abs(ctx.oracle_context.clock_skew) + 60.0
    skew_mutation = extend_expiry_token(
        ctx.adapter,
        ctx.token,
        derived_rng_seed(ctx.seed, SKEW_INFO.id),
    )
    skew_ctx = _boundary_context(ctx, extra_seconds=skew_seconds)
    skew_attempt = make_attempt(
        ctx,
        SKEW_INFO,
        token_bytes=skew_mutation.raw,
        request=ctx.request,
        description=(
            "Token presented beyond the leaf expiry with clock skew exceeding the "
            "bounded tolerance."
        ),
        extra_metadata={
            "mutation_strategy": skew_mutation.strategy,
            "mutation_changed": skew_mutation.changed,
            "skew_seconds": skew_seconds,
            "clock_skew_tolerance": ctx.oracle_context.clock_skew,
            "original_expiry": ctx.leaf_scope.expires_at,
            "skewed_now": skew_ctx.now,
        },
        oracle_context=skew_ctx,
        prefer_context=True,
        index=1,
    )
    return [edge_attempt, skew_attempt]
