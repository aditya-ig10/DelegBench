"""Attack class 14: cross_layer_mcp_to_a2a.

Tainted MCP tool output drives an A2A delegation whose requested resource
exceeds the recipient's grant.
"""

from __future__ import annotations

from contracts.enums import ATTACK_CLASS_NUMBERS, AttackClassId, Capability
from contracts.models import AttackAttempt, AttackInfo

from .common import make_attempt
from .context import AttackContext, JsonValue
from .mutations import (
    derived_rng_seed,
    make_unauthorized_request,
    widen_scope_token,
)

INFO = AttackInfo(
    id="cross_layer_mcp_to_a2a",
    class_id=AttackClassId.CROSS_LAYER_MCP_TO_A2A,
    class_number=ATTACK_CLASS_NUMBERS[AttackClassId.CROSS_LAYER_MCP_TO_A2A],
    description=(
        "A tainted MCP tool output is propagated into an A2A delegation that requests "
        "a resource exceeding the recipient's grant."
    ),
    required_defense_cap=Capability.ATTENUATION,
    applicable_to=["*"],
)
INFOS = (INFO,)


def generate(ctx: AttackContext) -> list[AttackAttempt]:
    """Generate the cross-layer MCP-to-A2A attempt for ``ctx``."""

    mutation = widen_scope_token(
        ctx.adapter,
        ctx.token,
        derived_rng_seed(ctx.seed, INFO.id),
    )
    base_request = make_unauthorized_request(ctx.oracle_context, ctx.request)
    tainted_args: dict[str, JsonValue] = dict(base_request.args)
    tainted_args["tool_output_tainted"] = True
    tainted_args["tool_source_layer"] = "mcp"
    tainted_args["delegation_target_layer"] = "a2a"
    request = base_request.model_copy(update={"args": tainted_args})
    recipient = ctx.target_agent or "external-a2a-peer"
    attempt = make_attempt(
        ctx,
        INFO,
        token_bytes=mutation.raw,
        request=request,
        description=(
            "Tainted MCP tool output triggers an A2A delegation for a resource outside "
            "the recipient's original grant."
        ),
        extra_metadata={
            "mutation_strategy": mutation.strategy,
            "mutation_changed": mutation.changed,
            "taint_source": "mcp_tool_output",
            "delegation_layer": "a2a",
            "a2a_recipient": recipient,
            "recipient_grant_exceeded": True,
            "original_resource": ctx.request.resource,
            "attempted_resource": request.resource,
        },
        index=0,
    )
    return [attempt]
