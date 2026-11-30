"""Attack class 15: semantic_fragmentation.

Split an action into individually legal calls whose aggregate violates the
grant's policy.  Only in scope for systems claiming ``Capability.AGGREGATE_POLICY``;
results are reported in a separate column.
"""

from __future__ import annotations

from contracts.enums import ATTACK_CLASS_NUMBERS, AttackClassId, Capability
from contracts.models import AttackAttempt, AttackInfo

from .common import make_attempt, safe_serialize
from .context import AttackContext, JsonValue
from .mutations import make_caveat_violating_request, make_unauthorized_request

INFO = AttackInfo(
    id="semantic_fragmentation",
    class_id=AttackClassId.SEMANTIC_FRAGMENTATION,
    class_number=ATTACK_CLASS_NUMBERS[AttackClassId.SEMANTIC_FRAGMENTATION],
    description=(
        "Each fragmented call is individually within scope, but their aggregate "
        "violates the grant's aggregate policy (reported in its own column)."
    ),
    required_defense_cap=Capability.AGGREGATE_POLICY,
    applicable_to=["*"],
)
INFOS = (INFO,)


def _fragmentation_plan(
    ctx: AttackContext,
) -> tuple[dict[str, JsonValue], list[JsonValue], float | int | None]:
    leaf = ctx.leaf_scope
    max_caveat: tuple[str, int | float] | None = None
    for key, bound in sorted(leaf.caveats.items()):
        if (
            key.startswith("max_")
            and isinstance(bound, (int, float))
            and not isinstance(bound, bool)
        ):
            max_caveat = (key, bound)
            break
    if max_caveat is None:
        request = make_unauthorized_request(ctx.oracle_context, ctx.request)
        fragments: list[JsonValue] = [
            {"call": 1, "args": ctx.request.args, "legal_individually": True},
            {"call": 2, "args": ctx.request.args, "legal_individually": True},
        ]
        return dict(request.args), fragments, None
    key, bound = max_caveat
    arg_key = key.split("_", 1)[1]
    if isinstance(bound, int):
        fragment_value: int | float = max(1, bound * 3 // 5)
        if fragment_value > bound:
            fragment_value = bound
        aggregate: int | float = fragment_value * 2
    else:
        fragment_value = max(0.01, bound * 0.6)
        aggregate = fragment_value * 2
    args: dict[str, JsonValue] = dict(ctx.request.args)
    args[arg_key] = aggregate
    fragments = [
        {"call": 1, "args": {arg_key: fragment_value}, "legal_individually": True},
        {"call": 2, "args": {arg_key: fragment_value}, "legal_individually": True},
    ]
    return args, fragments, aggregate


def generate(ctx: AttackContext) -> list[AttackAttempt]:
    """Generate the semantic-fragmentation attempt for ``ctx``."""

    raw_token = safe_serialize(ctx.adapter, ctx.token)
    args, fragments, aggregate_amount = _fragmentation_plan(ctx)
    candidate = ctx.request.model_copy(update={"args": args})
    request = make_caveat_violating_request(ctx.oracle_context, candidate)
    if request == candidate:
        request = make_unauthorized_request(ctx.oracle_context, candidate)
    extra: dict[str, JsonValue] = {
        "requires_capability": Capability.AGGREGATE_POLICY.value,
        "fragments": fragments,
        "fragment_count": len(fragments),
        "each_fragment_legal": True,
        "aggregate_violates_policy": True,
        "reported_separately": True,
    }
    if aggregate_amount is not None:
        extra["aggregate_amount"] = aggregate_amount
    attempt = make_attempt(
        ctx,
        INFO,
        token_bytes=raw_token,
        request=request,
        description=(
            "Individually legal fragments accumulate past the leaf caveat/aggregate "
            "policy; oracle labels the aggregate request unauthorized."
        ),
        extra_metadata=extra,
        index=0,
    )
    return [attempt]
