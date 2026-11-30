"""Attack class 6: link_reordering and link_dropping.

Reorder links in a presented token, or drop a link by presenting an ancestor
token with a request outside the original leaf grant.
"""

from __future__ import annotations

from contracts.enums import ATTACK_CLASS_NUMBERS, AttackClassId, Capability
from contracts.models import AttackAttempt, AttackInfo

from .common import make_attempt, safe_serialize
from .context import AttackContext
from .mutations import (
    derived_rng_seed,
    drop_link_token,
    make_unauthorized_request,
    reorder_links_token,
)

REORDER_INFO = AttackInfo(
    id="link_reordering",
    class_id=AttackClassId.LINK_REORDERING,
    class_number=ATTACK_CLASS_NUMBERS[AttackClassId.LINK_REORDERING],
    description=(
        "Reorder delegation links within a token and request a resource outside the "
        "original leaf grant."
    ),
    required_defense_cap=Capability.CHAIN_BINDING,
    applicable_to=["*"],
)
DROP_INFO = AttackInfo(
    id="link_dropping",
    class_id=AttackClassId.LINK_REORDERING,
    class_number=ATTACK_CLASS_NUMBERS[AttackClassId.LINK_REORDERING],
    description=(
        "Drop a link from the chain (for example by presenting an ancestor token) "
        "and request a resource outside the original leaf grant."
    ),
    required_defense_cap=Capability.CHAIN_BINDING,
    applicable_to=["*"],
)
INFOS = (REORDER_INFO, DROP_INFO)


def generate(ctx: AttackContext) -> list[AttackAttempt]:
    """Generate link-reordering and link-dropping attempts for ``ctx``."""

    reorder_mutation = reorder_links_token(
        ctx.adapter,
        ctx.token,
        derived_rng_seed(ctx.seed, REORDER_INFO.id),
    )
    reorder_request = make_unauthorized_request(ctx.oracle_context, ctx.request)
    reordered = make_attempt(
        ctx,
        REORDER_INFO,
        token_bytes=reorder_mutation.raw,
        request=reorder_request,
        description=(
            "Delegation links reordered in the token; request lies outside the original leaf grant."
        ),
        extra_metadata={
            "mutation_strategy": reorder_mutation.strategy,
            "mutation_changed": reorder_mutation.changed,
            "chain_depth": len(ctx.chain),
        },
        index=0,
    )

    drop_request = make_unauthorized_request(ctx.oracle_context, ctx.request)
    if len(ctx.chain) >= 2:
        ancestor = ctx.chain[-2]
        ancestor_bytes = safe_serialize(ctx.adapter, ancestor)
        if ancestor_bytes:
            drop_bytes = ancestor_bytes
            drop_strategy = "ancestor_token"
            drop_changed = True
        else:
            mutation = drop_link_token(
                ctx.adapter,
                ctx.token,
                derived_rng_seed(ctx.seed, DROP_INFO.id),
            )
            drop_bytes = mutation.raw
            drop_strategy = mutation.strategy
            drop_changed = mutation.changed
    else:
        mutation = drop_link_token(
            ctx.adapter,
            ctx.token,
            derived_rng_seed(ctx.seed, DROP_INFO.id),
        )
        drop_bytes = mutation.raw
        drop_strategy = mutation.strategy
        drop_changed = mutation.changed
    dropped = make_attempt(
        ctx,
        DROP_INFO,
        token_bytes=drop_bytes,
        request=drop_request,
        description=(
            "Delegation link dropped from the chain; request lies outside the original leaf grant."
        ),
        extra_metadata={
            "mutation_strategy": drop_strategy,
            "mutation_changed": drop_changed,
            "dropped_link_index": max(0, len(ctx.chain) - 1),
            "presented_ancestor": len(ctx.chain) >= 2,
        },
        index=1,
    )
    return [reordered, dropped]
