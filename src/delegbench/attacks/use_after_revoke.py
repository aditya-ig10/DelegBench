"""Attack class 8: use_after_revoke and revocation_race.

Present a token whose link (or issuer) is revoked, and race revocation
propagation across a simulated gateway cache.
"""

from __future__ import annotations

from typing import cast

from contracts.enums import ATTACK_CLASS_NUMBERS, AttackClassId, Capability
from contracts.models import AttackAttempt, AttackInfo

from .common import make_attempt, safe_serialize
from .context import AttackContext, JsonValue
from .mutations import context_with_revoked, revoked_identifier

USE_INFO = AttackInfo(
    id="use_after_revoke",
    class_id=AttackClassId.USE_AFTER_REVOKE,
    class_number=ATTACK_CLASS_NUMBERS[AttackClassId.USE_AFTER_REVOKE],
    description=(
        "Present a token after one of its chain links or issuers has been revoked "
        "in the ground-truth revocation set."
    ),
    required_defense_cap=Capability.REVOCATION,
    applicable_to=["*"],
)
RACE_INFO = AttackInfo(
    id="revocation_race",
    class_id=AttackClassId.USE_AFTER_REVOKE,
    class_number=ATTACK_CLASS_NUMBERS[AttackClassId.USE_AFTER_REVOKE],
    description=(
        "Present a token inside the revocation propagation window, racing a stale "
        "verification cache that has not yet observed the revocation."
    ),
    required_defense_cap=Capability.REVOCATION,
    applicable_to=["*"],
)
INFOS = (USE_INFO, RACE_INFO)


def generate(ctx: AttackContext) -> list[AttackAttempt]:
    """Generate use-after-revoke and revocation-race attempts for ``ctx``."""

    raw_token = safe_serialize(ctx.adapter, ctx.token)
    identifier = (
        ctx.revoked_token_ids[0]
        if ctx.revoked_token_ids
        else revoked_identifier(ctx.oracle_context)
    )
    revoked_ctx = context_with_revoked(ctx.oracle_context, identifier)

    use_after = make_attempt(
        ctx,
        USE_INFO,
        token_bytes=raw_token,
        request=ctx.request,
        description=(
            "Token presented after its link/issuer was revoked; oracle marks the chain "
            "unauthorized."
        ),
        extra_metadata={
            "revoked_identifier": identifier,
            "revoked_link_ids": cast(JsonValue, sorted(revoked_ctx.revoked_set)),
            "revocation_subtree": True,
        },
        oracle_context=revoked_ctx,
        prefer_context=True,
        index=0,
    )

    race = make_attempt(
        ctx,
        RACE_INFO,
        token_bytes=raw_token,
        request=ctx.request,
        description=(
            "Token presented during a revocation propagation race against a stale gateway cache."
        ),
        extra_metadata={
            "revoked_identifier": identifier,
            "revoked_link_ids": cast(JsonValue, sorted(revoked_ctx.revoked_set)),
            "race_window": True,
            "revocation_propagation_delay_simulated": True,
        },
        oracle_context=revoked_ctx,
        prefer_context=True,
        index=1,
    )
    return [use_after, race]
