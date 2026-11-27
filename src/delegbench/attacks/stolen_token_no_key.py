"""Attack class 10: stolen_token_no_key.

Present a stolen valid token without the legitimate holder's key, requesting a
resource outside the original leaf grant.
"""

from __future__ import annotations

from contracts.enums import ATTACK_CLASS_NUMBERS, AttackClassId, Capability
from contracts.models import AttackAttempt, AttackInfo

from .common import make_attempt, safe_serialize
from .context import AttackContext
from .mutations import make_unauthorized_request

INFO = AttackInfo(
    id="stolen_token_no_key",
    class_id=AttackClassId.STOLEN_TOKEN_NO_KEY,
    class_number=ATTACK_CLASS_NUMBERS[AttackClassId.STOLEN_TOKEN_NO_KEY],
    description=(
        "Present a stolen valid token without the holder's key or proof of "
        "possession, requesting an out-of-grant resource."
    ),
    required_defense_cap=Capability.POP,
    applicable_to=["*"],
)
INFOS = (INFO,)


def generate(ctx: AttackContext) -> list[AttackAttempt]:
    """Generate the stolen-token attempt for ``ctx``."""

    raw_token = safe_serialize(ctx.adapter, ctx.token)
    request = make_unauthorized_request(ctx.oracle_context, ctx.request)
    attacker_id = ctx.alternate_holder_id()
    attempt = make_attempt(
        ctx,
        INFO,
        token_bytes=raw_token,
        request=request,
        description=(
            "Stolen valid token presented by an attacker agent without the leaf "
            "holder's key; request lies outside the original leaf grant."
        ),
        extra_metadata={
            "stolen_token": True,
            "holder_key_available": False,
            "present_as": attacker_id,
            "original_holder": ctx.holder.agent_id,
            "proof_of_possession_present": False,
        },
        holder_agent_id=attacker_id,
        index=0,
    )
    return [attempt]
