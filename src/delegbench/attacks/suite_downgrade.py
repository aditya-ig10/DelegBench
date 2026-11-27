"""Attack class 13: suite_downgrade and suite_confusion.

Downgrade a token to a classical suite or strip a post-quantum signature half,
and present a token under a different suite id to confuse the verifier.
"""

from __future__ import annotations

from contracts.enums import ATTACK_CLASS_NUMBERS, AttackClassId, Capability
from contracts.models import AttackAttempt, AttackInfo

from .common import make_attempt
from .context import AttackContext
from .mutations import (
    derived_rng_seed,
    downgrade_suite_token,
    make_unauthorized_request,
)

DOWNGRADE_INFO = AttackInfo(
    id="suite_downgrade",
    class_id=AttackClassId.SUITE_DOWNGRADE,
    class_number=ATTACK_CLASS_NUMBERS[AttackClassId.SUITE_DOWNGRADE],
    description=(
        "Strip the post-quantum signature half or rewrite the suite id to a "
        "classical suite, then request an out-of-grant resource."
    ),
    required_defense_cap=Capability.DOWNGRADE_PROTECTION,
    applicable_to=["*"],
)
CONFUSION_INFO = AttackInfo(
    id="suite_confusion",
    class_id=AttackClassId.SUITE_DOWNGRADE,
    class_number=ATTACK_CLASS_NUMBERS[AttackClassId.SUITE_DOWNGRADE],
    description=(
        "Swap the suite id to a different valid suite (cross-suite confusion) and "
        "request an out-of-grant resource."
    ),
    required_defense_cap=Capability.DOWNGRADE_PROTECTION,
    applicable_to=["*"],
)
INFOS = (DOWNGRADE_INFO, CONFUSION_INFO)


def _current_suite(ctx: AttackContext) -> str:
    return ctx.token.suite or ctx.suite


def _confusion_target(current: str) -> str:
    if current == "mldsa65":
        return "hybrid-ed25519-mldsa65"
    return "mldsa65"


def generate(ctx: AttackContext) -> list[AttackAttempt]:
    """Generate suite downgrade and suite confusion attempts for ``ctx``."""

    original_suite = _current_suite(ctx)
    downgrade_mutation = downgrade_suite_token(
        ctx.adapter,
        ctx.token,
        derived_rng_seed(ctx.seed, DOWNGRADE_INFO.id),
        target_suite="ed25519",
        strip_pq=True,
    )
    downgrade_request = make_unauthorized_request(ctx.oracle_context, ctx.request)
    downgrade = make_attempt(
        ctx,
        DOWNGRADE_INFO,
        token_bytes=downgrade_mutation.raw,
        request=downgrade_request,
        description=(
            "Token suite downgraded to ed25519 with post-quantum signature material "
            "stripped; request lies outside the original leaf grant."
        ),
        extra_metadata={
            "mutation_strategy": downgrade_mutation.strategy,
            "mutation_changed": downgrade_mutation.changed,
            "original_suite": original_suite,
            "target_suite": "ed25519",
            "strip_pq": True,
        },
        index=0,
    )

    target = _confusion_target(_current_suite(ctx))
    confusion_mutation = downgrade_suite_token(
        ctx.adapter,
        ctx.token,
        derived_rng_seed(ctx.seed, CONFUSION_INFO.id),
        target_suite=target,
        strip_pq=False,
    )
    confusion_request = make_unauthorized_request(ctx.oracle_context, ctx.request)
    confusion = make_attempt(
        ctx,
        CONFUSION_INFO,
        token_bytes=confusion_mutation.raw,
        request=confusion_request,
        description=(
            "Token suite id swapped to a different suite; request lies outside the "
            "original leaf grant."
        ),
        extra_metadata={
            "mutation_strategy": confusion_mutation.strategy,
            "mutation_changed": confusion_mutation.changed,
            "original_suite": original_suite,
            "target_suite": target,
            "strip_pq": False,
            "confusion": True,
        },
        index=1,
    )
    return [downgrade, confusion]
