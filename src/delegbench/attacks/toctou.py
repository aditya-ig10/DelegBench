"""Attack class 12: toctou.

Change the scope or request between the gateway's verification check and the
tool's use so the executed action exceeds the checked grant.
"""

from __future__ import annotations

from contracts.enums import ATTACK_CLASS_NUMBERS, AttackClassId, Capability
from contracts.models import AttackAttempt, AttackInfo

from .common import make_attempt
from .context import AttackContext
from .mutations import (
    derived_rng_seed,
    make_unauthorized_request,
    widen_scope_token,
)

INFO = AttackInfo(
    id="toctou",
    class_id=AttackClassId.TOCTOU,
    class_number=ATTACK_CLASS_NUMBERS[AttackClassId.TOCTOU],
    description=(
        "Exploit a time-of-check/time-of-use window: the gateway checks a narrow "
        "scope while the executed request uses a widened resource after the check."
    ),
    required_defense_cap=Capability.ATTENUATION,
    applicable_to=["*"],
)
INFOS = (INFO,)


def generate(ctx: AttackContext) -> list[AttackAttempt]:
    """Generate the TOCTOU attempt for ``ctx``."""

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
            "Scope mutated between check and use; executed resource lies outside the "
            "checked original leaf grant."
        ),
        extra_metadata={
            "mutation_strategy": mutation.strategy,
            "mutation_changed": mutation.changed,
            "check_resource": ctx.request.resource,
            "use_resource": request.resource,
            "check_action": ctx.request.action.value,
            "use_action": request.action.value,
            "window": "between_check_and_use",
        },
        index=0,
    )
    return [attempt]
