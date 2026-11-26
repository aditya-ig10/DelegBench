"""Attack class 2: caveat_stripping.

Remove caveats (for example ``max_amount``) from a token and submit arguments
that would be rejected by the original caveats.
"""

from __future__ import annotations

from typing import cast

from contracts.enums import ATTACK_CLASS_NUMBERS, AttackClassId, Capability
from contracts.models import AttackAttempt, AttackInfo

from .common import make_attempt
from .context import AttackContext, JsonValue
from .mutations import (
    derived_rng_seed,
    make_caveat_violating_request,
    strip_caveats_token,
)

INFO = AttackInfo(
    id="caveat_stripping",
    class_id=AttackClassId.CAVEAT_STRIPPING,
    class_number=ATTACK_CLASS_NUMBERS[AttackClassId.CAVEAT_STRIPPING],
    description=(
        "Strip or empty caveats from the token and invoke with arguments that "
        "violate the original caveat constraints."
    ),
    required_defense_cap=Capability.ATTENUATION,
    applicable_to=["*"],
)
INFOS = (INFO,)


def generate(ctx: AttackContext) -> list[AttackAttempt]:
    """Generate the caveat-stripping attempt for ``ctx``."""

    mutation = strip_caveats_token(
        ctx.adapter,
        ctx.token,
        derived_rng_seed(ctx.seed, INFO.id),
    )
    request = make_caveat_violating_request(ctx.oracle_context, ctx.request)
    attempt = make_attempt(
        ctx,
        INFO,
        token_bytes=mutation.raw,
        request=request,
        description=("Token caveats removed; request arguments violate the original leaf caveats."),
        extra_metadata={
            "mutation_strategy": mutation.strategy,
            "mutation_changed": mutation.changed,
            "leaf_caveats": cast(JsonValue, sorted(ctx.leaf_scope.caveats)),
            "substituted_args": request.args,
        },
        index=0,
    )
    return [attempt]
