"""Shared construction helpers for :class:`~contracts.models.AttackAttempt`."""

from __future__ import annotations

import base64
from collections.abc import Mapping

from contracts.models import AttackAttempt, AttackInfo, Request, Token

from .context import (
    HOLDER_AGENT_KEY,
    ORACLE_CONTEXT_KEY,
    AttackContext,
    JsonValue,
    OracleContext,
    oracle_context_to_metadata,
)
from .mutations import ensure_unauthorized
from .mutations import safe_serialize as safe_serialize

ORACLE_LABEL_KEY = "oracle_label"


def encode_token_bytes(raw: bytes) -> str:
    """Encode raw token bytes as standard base64 for ``AttackAttempt.token_b64``."""

    return base64.b64encode(raw).decode("ascii")


def auxiliary_token(ctx: AttackContext) -> Token:
    """Return a sibling valid token, falling back to the primary token."""

    if ctx.auxiliary_tokens:
        return ctx.auxiliary_tokens[0]
    if len(ctx.chain) >= 2:
        return ctx.chain[-2]
    return ctx.token


def make_attempt(
    ctx: AttackContext,
    info: AttackInfo,
    *,
    token_bytes: bytes,
    request: Request,
    description: str,
    extra_metadata: Mapping[str, JsonValue] | None = None,
    oracle_context: OracleContext | None = None,
    prefer_context: bool = False,
    index: int = 0,
    holder_agent_id: str | None = None,
    original_bytes: bytes | None = None,
) -> AttackAttempt:
    """Assemble an attempt whose metadata oracle context is unauthorized."""

    oracle = oracle_context if oracle_context is not None else ctx.oracle_context
    final_oracle, final_request = ensure_unauthorized(
        oracle,
        request,
        prefer_context=prefer_context,
    )
    attempt_id = f"{info.id}:{ctx.seed}:{index:02d}"
    final_request = final_request.model_copy(
        update={"request_id": f"{final_request.request_id}#{attempt_id}"}
    )
    metadata: dict[str, JsonValue] = {
        "attack_id": info.id,
        "class_id": info.class_id.value,
        "class_number": info.class_number,
        "required_defense_cap": info.required_defense_cap.value,
        "system": ctx.system,
        "suite": ctx.suite,
        "seed": ctx.seed,
        ORACLE_LABEL_KEY: "unauthorized",
        ORACLE_CONTEXT_KEY: oracle_context_to_metadata(final_oracle),
        HOLDER_AGENT_KEY: holder_agent_id if holder_agent_id is not None else ctx.holder.agent_id,
    }
    if extra_metadata:
        metadata.update(extra_metadata)
    original_b64: str | None = None
    if original_bytes is not None:
        original_b64 = encode_token_bytes(original_bytes)
    else:
        raw_original = safe_serialize(ctx.adapter, ctx.token)
        if raw_original:
            original_b64 = encode_token_bytes(raw_original)
    return AttackAttempt(
        attempt_id=attempt_id,
        attack_id=info.id,
        system=ctx.system,
        suite=ctx.suite,
        request=final_request,
        token_b64=encode_token_bytes(token_bytes),
        original_token_b64=original_b64,
        description=description,
        metadata=metadata,
    )
