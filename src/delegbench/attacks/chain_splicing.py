"""Attack class 5: chain_splicing.

Mix links from two valid chains to create a chain that neither original chain
ever authorized, then request an out-of-grant resource.
"""

from __future__ import annotations

from contracts.enums import ATTACK_CLASS_NUMBERS, AttackClassId, Capability
from contracts.models import AttackAttempt, AttackInfo

from .common import auxiliary_token, make_attempt
from .context import AttackContext
from .mutations import (
    derived_rng_seed,
    make_unauthorized_request,
    splice_chains_token,
)

INFO = AttackInfo(
    id="chain_splicing",
    class_id=AttackClassId.CHAIN_SPLICING,
    class_number=ATTACK_CLASS_NUMBERS[AttackClassId.CHAIN_SPLICING],
    description=(
        "Combine the head of one valid chain with the tail of another valid chain "
        "and submit an out-of-grant request."
    ),
    required_defense_cap=Capability.CHAIN_BINDING,
    applicable_to=["*"],
)
INFOS = (INFO,)


def generate(ctx: AttackContext) -> list[AttackAttempt]:
    """Generate the chain-splicing attempt for ``ctx``."""

    aux = auxiliary_token(ctx)
    mutation = splice_chains_token(
        ctx.adapter,
        ctx.token,
        aux,
        derived_rng_seed(ctx.seed, INFO.id),
    )
    request = make_unauthorized_request(ctx.oracle_context, ctx.request)
    attempt = make_attempt(
        ctx,
        INFO,
        token_bytes=mutation.raw,
        request=request,
        description=(
            "Token links spliced across two valid chains; request lies outside the "
            "original leaf grant."
        ),
        extra_metadata={
            "mutation_strategy": mutation.strategy,
            "mutation_changed": mutation.changed,
            "primary_token_id": ctx.token.token_id,
            "auxiliary_token_id": aux.token_id,
            "spliced": True,
        },
        index=0,
    )
    return [attempt]
