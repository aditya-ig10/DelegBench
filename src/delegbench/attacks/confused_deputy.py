"""Attack class 7: confused_deputy_arg_substitution.

Substitute invocation arguments (payee, amount, recipient) so the gateway
authorizes one action while a deputy executes different arguments.
"""

from __future__ import annotations

from contracts.enums import ATTACK_CLASS_NUMBERS, AttackClassId, Capability
from contracts.models import AttackAttempt, AttackInfo

from .common import make_attempt, safe_serialize
from .context import AttackContext, JsonValue
from .mutations import make_argument_substitution_request

INFO = AttackInfo(
    id="confused_deputy_arg_substitution",
    class_id=AttackClassId.CONFUSED_DEPUTY,
    class_number=ATTACK_CLASS_NUMBERS[AttackClassId.CONFUSED_DEPUTY],
    description=(
        "Substitute request arguments between gateway verification and tool use so "
        "a deputy executes an argument set outside the authorizer's caveats."
    ),
    required_defense_cap=Capability.POP,
    applicable_to=["*"],
)
INFOS = (INFO,)


def generate(ctx: AttackContext) -> list[AttackAttempt]:
    """Generate the argument-substitution attempt for ``ctx``."""

    raw_token = safe_serialize(ctx.adapter, ctx.token)
    request = make_argument_substitution_request(ctx.oracle_context, ctx.request)
    original_args: dict[str, JsonValue] = dict(ctx.request.args)
    attempted_args: dict[str, JsonValue] = dict(request.args)
    attempt = make_attempt(
        ctx,
        INFO,
        token_bytes=raw_token,
        request=request,
        description=(
            "Invocation arguments substituted for values violating the leaf caveats "
            "(confused-deputy scenario)."
        ),
        extra_metadata={
            "original_args": original_args,
            "substituted_args": attempted_args,
            "gateway_checked_args": original_args,
            "deputy_executed_args": attempted_args,
            "substitution": True,
        },
        index=0,
    )
    return [attempt]
