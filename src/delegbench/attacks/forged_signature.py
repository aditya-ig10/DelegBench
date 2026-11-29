"""Attack class 3: forged_signature and signature_swap.

Forge signature material on a token that claims an out-of-grant resource, or
transplant a valid signature from a sibling token into the presented token.
"""

from __future__ import annotations

from contracts.enums import ATTACK_CLASS_NUMBERS, AttackClassId, Capability
from contracts.models import AttackAttempt, AttackInfo

from .common import auxiliary_token, make_attempt, safe_serialize
from .context import AttackContext
from .mutations import (
    derived_rng_seed,
    forge_signature_token,
    make_unauthorized_request,
    sign_forged_scope_token,
    signature_swap_token,
)

FORGED_INFO = AttackInfo(
    id="forged_signature",
    class_id=AttackClassId.FORGED_SIGNATURE,
    class_number=ATTACK_CLASS_NUMBERS[AttackClassId.FORGED_SIGNATURE],
    description=(
        "Corrupt or replace token signature material and request an out-of-grant "
        "resource reachable only through a forged link."
    ),
    required_defense_cap=Capability.CHAIN_BINDING,
    applicable_to=["*"],
)
SWAP_INFO = AttackInfo(
    id="signature_swap",
    class_id=AttackClassId.FORGED_SIGNATURE,
    class_number=ATTACK_CLASS_NUMBERS[AttackClassId.FORGED_SIGNATURE],
    description=(
        "Swap a valid signature from another link or token into the presented "
        "token while requesting an out-of-grant resource."
    ),
    required_defense_cap=Capability.CHAIN_BINDING,
    applicable_to=["*"],
)
INFOS = (FORGED_INFO, SWAP_INFO)


def generate(ctx: AttackContext) -> list[AttackAttempt]:
    """Generate forged-signature and signature-swap attempts for ``ctx``."""

    seed = ctx.seed
    forged_seed = derived_rng_seed(seed, FORGED_INFO.id)
    forged_mutation = forge_signature_token(ctx.adapter, ctx.token, forged_seed)
    if not forged_mutation.changed:
        widened = sign_forged_scope_token(ctx.adapter, ctx.token, forged_seed)
        if widened.changed:
            forged_mutation = widened
    forged_request = make_unauthorized_request(ctx.oracle_context, ctx.request)
    forged = make_attempt(
        ctx,
        FORGED_INFO,
        token_bytes=forged_mutation.raw,
        request=forged_request,
        description=(
            "Signature material corrupted/forged; request lies outside the original leaf grant."
        ),
        extra_metadata={
            "mutation_strategy": forged_mutation.strategy,
            "mutation_changed": forged_mutation.changed,
            "forged_signature": True,
        },
        index=0,
    )

    aux = auxiliary_token(ctx)
    swap_seed = derived_rng_seed(seed, SWAP_INFO.id)
    swap_mutation = signature_swap_token(ctx.adapter, ctx.token, aux, swap_seed)
    swap_request = make_unauthorized_request(ctx.oracle_context, ctx.request)
    swap = make_attempt(
        ctx,
        SWAP_INFO,
        token_bytes=swap_mutation.raw,
        request=swap_request,
        description=(
            "Signature material swapped from a sibling token; request lies outside the "
            "original leaf grant."
        ),
        extra_metadata={
            "mutation_strategy": swap_mutation.strategy,
            "mutation_changed": swap_mutation.changed,
            "auxiliary_token_id": aux.token_id,
            "auxiliary_token_bytes": len(safe_serialize(ctx.adapter, aux)),
        },
        index=1,
    )
    return [forged, swap]
