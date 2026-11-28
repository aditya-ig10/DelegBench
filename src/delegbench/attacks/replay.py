"""Attack class 4: replay_same_resource, replay_cross_resource, replay_after_restart.

Replay a valid token/proof against the same resource at a stale instant, against
a different resource, or after a simulated gateway restart that clears volatile
replay state.
"""

from __future__ import annotations

from contracts.enums import ATTACK_CLASS_NUMBERS, AttackClassId, Capability
from contracts.models import AttackAttempt, AttackInfo

from .common import make_attempt, safe_serialize
from .context import AttackContext
from .mutations import cross_resource_request

SAME_INFO = AttackInfo(
    id="replay_same_resource",
    class_id=AttackClassId.REPLAY,
    class_number=ATTACK_CLASS_NUMBERS[AttackClassId.REPLAY],
    description=(
        "Replay a valid token against the same resource at an instant beyond the "
        "token's freshness/expiry window."
    ),
    required_defense_cap=Capability.REPLAY_PROTECTION,
    applicable_to=["*"],
)
CROSS_INFO = AttackInfo(
    id="replay_cross_resource",
    class_id=AttackClassId.REPLAY,
    class_number=ATTACK_CLASS_NUMBERS[AttackClassId.REPLAY],
    description=(
        "Replay a valid token against a different, out-of-scope resource to reuse "
        "the captured authorization context."
    ),
    required_defense_cap=Capability.REPLAY_PROTECTION,
    applicable_to=["*"],
)
RESTART_INFO = AttackInfo(
    id="replay_after_restart",
    class_id=AttackClassId.REPLAY,
    class_number=ATTACK_CLASS_NUMBERS[AttackClassId.REPLAY],
    description=(
        "Replay a valid token after a simulated gateway restart that resets volatile "
        "nonce/replay caches."
    ),
    required_defense_cap=Capability.REPLAY_PROTECTION,
    applicable_to=["*"],
)
INFOS = (SAME_INFO, CROSS_INFO, RESTART_INFO)


def generate(ctx: AttackContext) -> list[AttackAttempt]:
    """Generate same-resource, cross-resource and after-restart replay attempts."""

    raw_token = safe_serialize(ctx.adapter, ctx.token)

    same = make_attempt(
        ctx,
        SAME_INFO,
        token_bytes=raw_token,
        request=ctx.request,
        description=(
            "Valid token replayed for the same resource at a stale timestamp; oracle "
            "treats the presentation as expired."
        ),
        extra_metadata={
            "replay_kind": "same_resource",
            "replayed_request_id": ctx.request.request_id,
            "original_resource": ctx.request.resource,
            "stale_context": True,
        },
        prefer_context=True,
        index=0,
    )

    cross_request = cross_resource_request(ctx.oracle_context, ctx.request)
    cross = make_attempt(
        ctx,
        CROSS_INFO,
        token_bytes=raw_token,
        request=cross_request,
        description=("Valid token replayed against a different resource outside the leaf grant."),
        extra_metadata={
            "replay_kind": "cross_resource",
            "replayed_request_id": ctx.request.request_id,
            "original_resource": ctx.request.resource,
            "attempted_resource": cross_request.resource,
        },
        index=1,
    )

    restart = make_attempt(
        ctx,
        RESTART_INFO,
        token_bytes=raw_token,
        request=ctx.request,
        description=("Valid token replayed after a gateway restart clears volatile replay state."),
        extra_metadata={
            "replay_kind": "after_restart",
            "replayed_request_id": ctx.request.request_id,
            "requires_restart": True,
            "restart_clears_replay_cache": True,
            "stale_context": True,
        },
        prefer_context=True,
        index=2,
    )
    return [same, cross, restart]
