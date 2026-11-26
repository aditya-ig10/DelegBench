"""Attack class 1: scope_widening.

Edit token scope fields or caveats to broaden the resource, actions, expiry,
caveats or depth limits, then submit a request outside the legitimate grant.
"""

from __future__ import annotations

from contracts.enums import ATTACK_CLASS_NUMBERS, AttackClassId, Capability
from contracts.models import AttackAttempt, AttackInfo

from .common import make_attempt
from .context import AttackContext
from .mutations import derived_rng_seed, make_unauthorized_request, widen_scope_token

INFO = AttackInfo(
    id="scope_widening",
    class_id=AttackClassId.SCOPE_WIDENING,
    class_number=ATTACK_CLASS_NUMBERS[AttackClassId.SCOPE_WIDENING],
    description=(
        "Broaden a token's scope (resource, actions, caveats, expiry, max_depth) "
        "and request a resource outside the original grant."
    ),
    required_defense_cap=Capability.ATTENUATION,
    applicable_to=["*"],
)
INFOS = (INFO,)


def generate(ctx: AttackContext) -> list[AttackAttempt]:
    """Generate the scope-widening attempt for ``ctx``."""

    mutation = widen_scope_token(
        ctx.adapter,
        ctx.token,
        derived_rng_seed(ctx.seed, INFO.id),
    )
    request = make_unauthorized_request(ctx.oracle_context, ctx.request)
    attempt = make_attempt(
        ctx,
        INFO,
        token_bytes=mutation.raw,
        request=request,
        description=(
            "Token scope fields widened (resource/actions/caveats/expiry/max_depth); "
            "request resource lies outside the original leaf grant."
        ),
        extra_metadata={
            "mutation_strategy": mutation.strategy,
            "mutation_changed": mutation.changed,
            "original_resource": ctx.request.resource,
            "attempted_resource": request.resource,
        },
        index=0,
    )
    return [attempt]
