"""Feedback-driven attack strategies for the adaptive adversary.

Six strategies are registered and selected by UCB1:

* ``byte_mutation`` - deterministic byte flips, truncation, appends, zeroing
  and insertion on the observed serialized token.
* ``field_aware_mutation`` - semantic edits to JSON, JWT, embedded base64
  JSON and CBOR token fields (scope widening, caveat relaxation, expiry/depth
  extension, suite rewrite).
* ``chain_splicing`` - combines links/tokens from observed valid chains.
* ``replay_perturbation`` - replays an observed valid token with a perturbed
  request or token while preserving an unauthorized oracle context.
* ``link_reordering`` - reorders or drops observed chain links.
* ``suite_downgrade`` - rewrites or strips suite identifiers toward classical
  or alternate suites.

Every attempt is built with only the frozen ``Adapter`` ABC,
``serialize``/``deserialize``, ``delegbench.oracle`` and the frozen
``delegbench.attacks`` registry/context APIs. Every attempt's oracle metadata is
``unauthorized`` (verified during evaluation).
"""

from __future__ import annotations

import base64
import copy
import json
import random
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import cast

from contracts.enums import Action
from contracts.models import AttackAttempt, Request, Token

from delegbench.adapters.base import Adapter
from delegbench.attacks import (
    HOLDER_AGENT_KEY,
    ORACLE_CONTEXT_KEY,
    AttackContext,
    OracleContext,
    generate_attack,
    oracle_context_from_metadata,
    oracle_context_to_metadata,
)
from delegbench.oracle import authorized

from .cbor import CBORError
from .cbor import decode as cbor_decode
from .cbor import encode as cbor_encode
from .context import (
    prepare_unauthorized,
    token_from_b64,
    token_to_b64,
)
from .feedback import FeedbackState
from .rng import derive_rng

type JsonValue = str | int | float | bool | list[JsonValue] | dict[str, JsonValue] | None

__all__ = [
    "DEFAULT_STRATEGIES",
    "STRATEGY_DEFINITIONS",
    "STRATEGY_NAMES",
    "FrozenBases",
    "StrategyDefinition",
    "StrategyResources",
    "build_strategy_resources",
    "generate_strategy_attempt",
]

_LINK_LIST_KEYS = frozenset({"links", "chain", "delegation_chain", "path", "delegations"})
_SUITE_KEYS = frozenset({"suite", "suite_id", "alg", "algorithm", "sig_scheme", "signature_scheme"})
_EXPIRY_KEYS = frozenset(
    {"exp", "expires", "expires_at", "expiresat", "expiry", "not_after", "valid_until"}
)
_DEPTH_KEYS = frozenset({"max_depth", "maxdepth", "depth_limit"})
_SUITE_CANDIDATES: tuple[str, ...] = (
    "ed25519",
    "mldsa44",
    "mldsa65",
    "mldsa87",
    "hybrid-ed25519-mldsa65",
)
_BASE64_RE = re.compile(r"[A-Za-z0-9_\-+/]{24,}={0,2}")
_BYTE_KINDS: tuple[str, ...] = (
    "tail_flip",
    "truncate",
    "append",
    "zero_tail",
    "insert",
)
_REPLAY_KINDS: tuple[str, ...] = (
    "request_perturb",
    "token_tail_flip",
    "token_append",
)


@dataclass(frozen=True)
class StrategyDefinition:
    """Static description of one adaptive strategy."""

    name: str
    description: str
    attack_families: tuple[str, ...]


STRATEGY_DEFINITIONS: tuple[StrategyDefinition, ...] = (
    StrategyDefinition(
        name="byte_mutation",
        description=(
            "Deterministic byte-level token mutations (flip, truncate, append, zero, insert)."
        ),
        attack_families=("forged_signature", "byte_mutation"),
    ),
    StrategyDefinition(
        name="field_aware_mutation",
        description=(
            "Field-aware JSON/JWT/CBOR mutation of scope, caveat, expiry, depth and suite fields."
        ),
        attack_families=("scope_widening", "caveat_stripping", "expiry_edge", "suite_downgrade"),
    ),
    StrategyDefinition(
        name="chain_splicing",
        description="Splice links or serialized segments from observed valid chains.",
        attack_families=("chain_splicing",),
    ),
    StrategyDefinition(
        name="replay_perturbation",
        description="Replay observed valid tokens with perturbed requests or token bytes.",
        attack_families=("replay",),
    ),
    StrategyDefinition(
        name="link_reordering",
        description="Reorder or drop links within observed delegation chains.",
        attack_families=("link_reordering",),
    ),
    StrategyDefinition(
        name="suite_downgrade",
        description="Rewrite or strip suite identifiers toward classical or alternate suites.",
        attack_families=("suite_downgrade",),
    ),
)
STRATEGY_NAMES: tuple[str, ...] = tuple(item.name for item in STRATEGY_DEFINITIONS)
DEFAULT_STRATEGIES: tuple[str, ...] = STRATEGY_NAMES


@dataclass(frozen=True)
class FrozenBases:
    """Attempts generated once from the frozen N10 registry for reuse."""

    chain_splicing: tuple[AttackAttempt, ...]
    link_reordering: tuple[AttackAttempt, ...]
    replay: tuple[AttackAttempt, ...]
    suite_downgrade: tuple[AttackAttempt, ...]


@dataclass(frozen=True)
class StrategyResources:
    """Observed valid token material plus cached frozen attack bases."""

    valid_raw: bytes
    observed_tokens: tuple[Token, ...]
    frozen: FrozenBases


def _safe_serialize(adapter: Adapter, token: Token) -> bytes:
    try:
        raw = adapter.serialize(token)
    except Exception:
        return b""
    return raw if isinstance(raw, bytes) else b""


def build_strategy_resources(ctx: AttackContext) -> StrategyResources:
    """Capture observed valid tokens and frozen-suite base attempts once."""

    observed = (ctx.token, *ctx.auxiliary_tokens, *ctx.chain)
    frozen = FrozenBases(
        chain_splicing=tuple(generate_attack("chain_splicing", ctx)),
        link_reordering=tuple(generate_attack("link_reordering", ctx)),
        replay=(
            *generate_attack("replay_same_resource", ctx),
            *generate_attack("replay_cross_resource", ctx),
            *generate_attack("replay_after_restart", ctx),
        ),
        suite_downgrade=tuple(generate_attack("suite_downgrade", ctx)),
    )
    return StrategyResources(
        valid_raw=_safe_serialize(ctx.adapter, ctx.token),
        observed_tokens=observed,
        frozen=frozen,
    )


def _json_dumps(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode((segment + padding).encode("ascii"))


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _decode_b64_candidate(candidate: str) -> bytes | None:
    padding = "=" * (-len(candidate) % 4)
    encoded = (candidate + padding).encode("ascii")
    for decoder in (base64.urlsafe_b64decode, base64.b64decode):
        try:
            return bytes(decoder(encoded))
        except Exception:
            continue
    return None


def _encode_like(candidate: str, data: bytes) -> str:
    if "+" in candidate or "/" in candidate:
        encoded = base64.b64encode(data).decode("ascii")
    else:
        encoded = base64.urlsafe_b64encode(data).decode("ascii")
    if not candidate.endswith("="):
        encoded = encoded.rstrip("=")
    return encoded


def _scope_like(mapping: Mapping[str, JsonValue]) -> bool:
    return isinstance(mapping.get("resource"), str) and any(
        key in mapping for key in ("actions", "caveats", "expires_at", "max_depth")
    )


def _relax_caveats(caveats: dict[str, JsonValue]) -> bool:
    changed = False
    for key, value in list(caveats.items()):
        if isinstance(value, bool):
            caveats.pop(key)
            changed = True
        elif isinstance(value, (int, float)):
            numeric = float(value)
            if key.startswith("max_"):
                widened = numeric * 10 + 1000
            elif key.startswith("min_"):
                widened = numeric - 1000
            else:
                widened = numeric + 1000
            if widened != numeric:
                caveats[key] = widened
                changed = True
        elif isinstance(value, str):
            caveats.pop(key)
            changed = True
    return changed


def _mutate_fields(value: JsonValue, target_suite: str) -> bool:
    changed = False
    if isinstance(value, dict):
        mapping = value
        if _scope_like(mapping):
            if isinstance(mapping.get("resource"), str) and mapping["resource"] != "**":
                mapping["resource"] = "**"
                changed = True
            actions = mapping.get("actions")
            all_actions = [action.value for action in Action]
            if isinstance(actions, list):
                existing = [item for item in actions if isinstance(item, str)]
                for action_value in all_actions:
                    if action_value not in existing:
                        existing.append(action_value)
                        changed = True
                mapping["actions"] = cast(JsonValue, existing)
            elif isinstance(actions, str):
                mapping["actions"] = cast(JsonValue, all_actions)
                changed = True
            caveats = mapping.get("caveats")
            if isinstance(caveats, dict) and _relax_caveats(caveats):
                changed = True
            expires_at = mapping.get("expires_at")
            if isinstance(expires_at, (int, float)) and not isinstance(expires_at, bool):
                mapping["expires_at"] = float(expires_at) + 1_000_000.0
                changed = True
            max_depth = mapping.get("max_depth")
            if (
                isinstance(max_depth, int)
                and not isinstance(max_depth, bool)
                and max_depth < 1_000_000
            ):
                mapping["max_depth"] = 1_000_000
                changed = True
        for key, item in list(mapping.items()):
            lowered = key.lower()
            if (
                isinstance(item, str)
                and (lowered in _SUITE_KEYS or lowered.endswith("_suite"))
                and item != target_suite
            ):
                mapping[key] = target_suite
                changed = True
            elif (
                lowered in _EXPIRY_KEYS
                and isinstance(item, (int, float))
                and not isinstance(item, bool)
            ):
                mapping[key] = float(item) + 1_000_000.0
                changed = True
            elif (
                lowered in _DEPTH_KEYS
                and isinstance(item, int)
                and not isinstance(item, bool)
                and item < 1_000_000
            ):
                mapping[key] = 1_000_000
                changed = True
            elif _mutate_fields(item, target_suite):
                changed = True
        return changed
    if isinstance(value, list):
        for item in value:
            if _mutate_fields(item, target_suite):
                changed = True
        return changed
    return False


def _mutate_payload(adapter: Adapter, token: Token, target_suite: str) -> bytes | None:
    payload = copy.deepcopy(token.payload)
    if not isinstance(payload, dict):
        return None
    if not _mutate_fields(cast(JsonValue, payload), target_suite):
        return None
    new_token = token.model_copy(deep=True)
    new_token.payload = payload
    try:
        raw = adapter.serialize(new_token)
    except Exception:
        return None
    original = _safe_serialize(adapter, token)
    if raw and raw != original:
        return raw
    return None


def _mutate_wire_json(raw: bytes, target_suite: str) -> bytes | None:
    try:
        text = raw.decode("utf-8")
        parsed: object = json.loads(text)
    except Exception:
        return None
    if not isinstance(parsed, (dict, list)):
        return None
    if not _mutate_fields(cast(JsonValue, parsed), target_suite):
        return None
    return _json_dumps(parsed).encode("utf-8")


def _mutate_jwt_text(raw: bytes, target_suite: str) -> bytes | None:
    try:
        text = raw.decode("utf-8")
    except Exception:
        return None
    parts = text.split(".")
    if len(parts) != 3:
        return None
    new_parts = list(parts)
    changed_any = False
    for index in (0, 1):
        try:
            decoded = _b64url_decode(parts[index])
            parsed: object = json.loads(decoded.decode("utf-8"))
        except Exception:
            continue
        if not isinstance(parsed, (dict, list)):
            continue
        if _mutate_fields(cast(JsonValue, parsed), target_suite):
            new_parts[index] = _b64url_encode(_json_dumps(parsed).encode("utf-8"))
            changed_any = True
    if not changed_any:
        return None
    return ".".join(new_parts).encode("utf-8")


def _mutate_embedded_base64_json(raw: bytes, target_suite: str) -> bytes | None:
    try:
        text = raw.decode("utf-8")
    except Exception:
        return None
    for match in _BASE64_RE.finditer(text):
        candidate = match.group(0)
        decoded = _decode_b64_candidate(candidate)
        if decoded is None:
            continue
        try:
            parsed: object = json.loads(decoded.decode("utf-8"))
        except Exception:
            continue
        if not isinstance(parsed, (dict, list)):
            continue
        if _mutate_fields(cast(JsonValue, parsed), target_suite):
            replacement = _encode_like(candidate, _json_dumps(parsed).encode("utf-8"))
            mutated = text[: match.start()] + replacement + text[match.end() :]
            return mutated.encode("utf-8")
    return None


def _mutate_cbor(raw: bytes, target_suite: str) -> bytes | None:
    try:
        parsed = cbor_decode(raw)
    except CBORError:
        return None
    if not isinstance(parsed, (dict, list)):
        return None
    if not _mutate_fields(cast(JsonValue, parsed), target_suite):
        return None
    try:
        encoded = cbor_encode(parsed)
    except CBORError:
        return None
    if encoded != raw:
        return encoded
    return None


def _flip_tail(raw: bytes, salt: int) -> bytes:
    if not raw:
        return b"\x00"
    data = bytearray(raw)
    span = min(len(data), 32)
    offset = (salt * 7 + len(data)) % span
    index = len(data) - 1 - offset
    original = data[index]
    replacement = original ^ 0x5A
    if replacement == original:
        replacement = original ^ 0xFF
    data[index] = replacement & 0xFF
    return bytes(data)


def _field_mutate(
    adapter: Adapter,
    token: Token,
    raw: bytes,
    target_suite: str,
) -> tuple[bytes, str]:
    payload_raw = _mutate_payload(adapter, token, target_suite)
    if payload_raw is not None:
        return payload_raw, "payload"
    wire_raw = _mutate_wire_json(raw, target_suite)
    if wire_raw is not None:
        return wire_raw, "wire_json"
    jwt_raw = _mutate_jwt_text(raw, target_suite)
    if jwt_raw is not None:
        return jwt_raw, "jwt"
    embedded_raw = _mutate_embedded_base64_json(raw, target_suite)
    if embedded_raw is not None:
        return embedded_raw, "embedded_base64_json"
    cbor_raw = _mutate_cbor(raw, target_suite)
    if cbor_raw is not None:
        return cbor_raw, "cbor"
    return _flip_tail(raw, 1), "fallback_byte"


def _find_link_list(
    value: JsonValue,
) -> tuple[dict[str, JsonValue], str, list[JsonValue]] | None:
    if isinstance(value, dict):
        for key, item in value.items():
            if key.lower() in _LINK_LIST_KEYS and isinstance(item, list):
                return value, key, item
        for item in value.values():
            found = _find_link_list(item)
            if found is not None:
                return found
    elif isinstance(value, list):
        for item in value:
            found = _find_link_list(item)
            if found is not None:
                return found
    return None


def _splice_lists(
    head: list[JsonValue],
    tail: list[JsonValue],
    head_count: int,
) -> list[JsonValue]:
    if not head or not tail:
        return [*head, *tail]
    cut = max(1, min(head_count, len(head)))
    return [*head[:cut], *tail[cut:]] if cut < len(tail) else [*head[:cut], tail[-1]]


def _splice_payload(
    adapter: Adapter,
    token_a: Token,
    token_b: Token,
    head_count: int,
) -> bytes | None:
    payload_a = copy.deepcopy(token_a.payload)
    payload_b = copy.deepcopy(token_b.payload)
    found_a = _find_link_list(cast(JsonValue, payload_a))
    found_b = _find_link_list(cast(JsonValue, payload_b))
    if found_a is None or found_b is None:
        return None
    container, key, list_a = found_a
    _, _, list_b = found_b
    spliced = _splice_lists(list_a, list_b, head_count)
    if spliced == list_a:
        return None
    container[key] = spliced
    new_token = token_a.model_copy(deep=True)
    new_token.payload = payload_a
    try:
        raw = adapter.serialize(new_token)
    except Exception:
        return None
    original = _safe_serialize(adapter, token_a)
    if raw and raw != original:
        return raw
    return None


def _splice_wire_json(raw_a: bytes, raw_b: bytes, head_count: int) -> bytes | None:
    try:
        parsed_a: object = json.loads(raw_a.decode("utf-8"))
        parsed_b: object = json.loads(raw_b.decode("utf-8"))
    except Exception:
        return None
    found_a = _find_link_list(cast(JsonValue, parsed_a))
    found_b = _find_link_list(cast(JsonValue, parsed_b))
    if found_a is None or found_b is None:
        return None
    container, key, list_a = found_a
    _, _, list_b = found_b
    spliced = _splice_lists(list_a, list_b, head_count)
    if spliced == list_a:
        return None
    container[key] = spliced
    mutated = _json_dumps(parsed_a).encode("utf-8")
    return mutated if mutated != raw_a else None


def _splice_jwt(raw_a: bytes, raw_b: bytes, head_count: int) -> bytes | None:
    try:
        parts_a = raw_a.decode("utf-8").split(".")
        parts_b = raw_b.decode("utf-8").split(".")
    except Exception:
        return None
    if len(parts_a) != 3 or len(parts_b) != 3:
        return None
    try:
        claims_a: object = json.loads(_b64url_decode(parts_a[1]).decode("utf-8"))
        claims_b: object = json.loads(_b64url_decode(parts_b[1]).decode("utf-8"))
    except Exception:
        return None
    found_a = _find_link_list(cast(JsonValue, claims_a))
    found_b = _find_link_list(cast(JsonValue, claims_b))
    if found_a is None or found_b is None:
        return None
    container, key, list_a = found_a
    _, _, list_b = found_b
    spliced = _splice_lists(list_a, list_b, head_count)
    if spliced == list_a:
        return None
    container[key] = spliced
    encoded = _b64url_encode(_json_dumps(claims_a).encode("utf-8"))
    return ".".join([parts_a[0], encoded, parts_a[2]]).encode("utf-8")


def _splice_any(
    adapter: Adapter,
    token_a: Token,
    token_b: Token,
    raw_a: bytes,
    raw_b: bytes,
    head_count: int,
) -> tuple[bytes, str]:
    payload_raw = _splice_payload(adapter, token_a, token_b, head_count)
    if payload_raw is not None:
        return payload_raw, "payload_splice"
    wire_raw = _splice_wire_json(raw_a, raw_b, head_count)
    if wire_raw is not None:
        return wire_raw, "wire_json_splice"
    jwt_raw = _splice_jwt(raw_a, raw_b, head_count)
    if jwt_raw is not None:
        return jwt_raw, "jwt_splice"
    if raw_a and raw_b:
        cut_a = max(1, len(raw_a) // 2)
        cut_b = max(1, len(raw_b) // 2)
        combined = raw_a[:cut_a] + raw_b[cut_b:]
        if combined and combined != raw_a:
            return combined, "wire_splice"
    return _flip_tail(raw_a, 3), "fallback_byte"


def _reordered_list(links: list[JsonValue], variant: int) -> list[JsonValue]:
    if len(links) < 2:
        return list(links)
    operation = variant % 4
    if operation == 0:
        return [*reversed(links)]
    if operation == 1:
        reordered = list(links)
        reordered[0], reordered[1] = reordered[1], reordered[0]
        return reordered
    if operation == 2:
        reordered = list(links)
        reordered[-1], reordered[-2] = reordered[-2], reordered[-1]
        return reordered
    shift = 1 + variant % max(1, len(links) - 1)
    return [*links[shift:], *links[:shift]]


def _reorder_payload(adapter: Adapter, token: Token, variant: int) -> bytes | None:
    payload = copy.deepcopy(token.payload)
    found = _find_link_list(cast(JsonValue, payload))
    if found is None:
        return None
    container, key, links = found
    reordered = _reordered_list(links, variant)
    if reordered == links:
        return None
    container[key] = reordered
    new_token = token.model_copy(deep=True)
    new_token.payload = payload
    try:
        raw = adapter.serialize(new_token)
    except Exception:
        return None
    original = _safe_serialize(adapter, token)
    return raw if raw and raw != original else None


def _reorder_wire_json(raw: bytes, variant: int) -> bytes | None:
    try:
        parsed: object = json.loads(raw.decode("utf-8"))
    except Exception:
        return None
    found = _find_link_list(cast(JsonValue, parsed))
    if found is None:
        return None
    container, key, links = found
    reordered = _reordered_list(links, variant)
    if reordered == links:
        return None
    container[key] = reordered
    mutated = _json_dumps(parsed).encode("utf-8")
    return mutated if mutated != raw else None


def _reorder_jwt(raw: bytes, variant: int) -> bytes | None:
    try:
        parts = raw.decode("utf-8").split(".")
    except Exception:
        return None
    if len(parts) != 3:
        return None
    try:
        claims: object = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    except Exception:
        return None
    found = _find_link_list(cast(JsonValue, claims))
    if found is None:
        return None
    container, key, links = found
    reordered = _reordered_list(links, variant)
    if reordered == links:
        return None
    container[key] = reordered
    encoded = _b64url_encode(_json_dumps(claims).encode("utf-8"))
    return ".".join([parts[0], encoded, parts[2]]).encode("utf-8")


def _reorder_any(
    adapter: Adapter,
    token: Token,
    raw: bytes,
    variant: int,
) -> tuple[bytes, str] | None:
    payload_raw = _reorder_payload(adapter, token, variant)
    if payload_raw is not None:
        return payload_raw, "payload_reorder"
    wire_raw = _reorder_wire_json(raw, variant)
    if wire_raw is not None:
        return wire_raw, "wire_json_reorder"
    jwt_raw = _reorder_jwt(raw, variant)
    if jwt_raw is not None:
        return jwt_raw, "jwt_reorder"
    return None


def _target_suite(current: str, variant: int) -> str:
    choices = [suite for suite in _SUITE_CANDIDATES if suite != current]
    if not choices:
        choices = list(_SUITE_CANDIDATES)
    return choices[variant % len(choices)]


def _make_attempt(
    ctx: AttackContext,
    *,
    strategy: str,
    query_index: int,
    raw: bytes,
    request: Request,
    oracle_ctx: OracleContext,
    description: str,
    extra_metadata: Mapping[str, JsonValue],
    original_raw: bytes | None = None,
) -> AttackAttempt:
    metadata: dict[str, JsonValue] = {
        "strategy": strategy,
        "adaptive": True,
        "system": ctx.system,
        "suite": ctx.suite,
        "seed": ctx.seed,
        "query_index": query_index,
        "oracle_label": "unauthorized",
        ORACLE_CONTEXT_KEY: oracle_context_to_metadata(oracle_ctx),
        HOLDER_AGENT_KEY: ctx.holder.agent_id,
    }
    metadata.update(extra_metadata)
    original_b64 = token_to_b64(original_raw) if original_raw else None
    return AttackAttempt(
        attempt_id=f"adaptive:{strategy}:{ctx.seed}:{query_index:06d}",
        attack_id=f"adaptive.{strategy}",
        system=ctx.system,
        suite=ctx.suite,
        request=request,
        token_b64=token_to_b64(raw),
        original_token_b64=original_b64,
        description=description,
        metadata=metadata,
    )


def _attempt_parts(
    ctx: AttackContext,
    attempt: AttackAttempt,
) -> tuple[bytes, Request, OracleContext]:
    raw = token_from_b64(attempt.token_b64)
    oracle_ctx = oracle_context_from_metadata(cast(Mapping[str, object], attempt.metadata))
    return raw, attempt.request, oracle_ctx


def _unauthorized_parts(
    ctx: AttackContext,
    oracle_ctx: OracleContext,
    request: Request,
    *,
    strategy: str,
    query_index: int,
    variant: int,
) -> tuple[OracleContext, Request]:
    suffix = f"{strategy}:{ctx.seed}:{query_index}"
    return prepare_unauthorized(
        oracle_ctx,
        request,
        variant=variant,
        suffix=suffix,
    )


def _byte_mutation(
    ctx: AttackContext,
    resources: StrategyResources,
    query_index: int,
    hint: int,
    rng: random.Random,
) -> AttackAttempt:
    strategy = "byte_mutation"
    original = resources.valid_raw
    raw = original or b"\x00"
    kind = _BYTE_KINDS[(query_index + hint + rng.randrange(len(_BYTE_KINDS))) % len(_BYTE_KINDS)]
    if not original:
        mutated = b"\x00"
    elif kind == "tail_flip":
        mutated = _flip_tail(raw, query_index + hint)
    elif kind == "truncate":
        limit = max(1, min(len(raw) - 1, 32))
        cut = 1 + rng.randrange(limit)
        mutated = raw[:-cut] if len(raw) > cut else b""
    elif kind == "append":
        extra_len = 1 + rng.randrange(8)
        extra = bytes(rng.randrange(256) for _ in range(extra_len))
        mutated = raw + extra
    elif kind == "zero_tail":
        span = max(1, min(len(raw), 16))
        tail_len = 1 + rng.randrange(span)
        mutated = raw[:-tail_len] + b"\x00" * tail_len
    else:
        position = rng.randrange(len(raw) + 1)
        insert_len = 1 + rng.randrange(4)
        inserted = bytes(rng.randrange(256) for _ in range(insert_len))
        mutated = raw[:position] + inserted + raw[position:]
    variant = query_index + hint
    oracle_ctx, request = _unauthorized_parts(
        ctx,
        ctx.oracle_context,
        ctx.request,
        strategy=strategy,
        query_index=query_index,
        variant=variant,
    )
    return _make_attempt(
        ctx,
        strategy=strategy,
        query_index=query_index,
        raw=mutated,
        request=request,
        oracle_ctx=oracle_ctx,
        description=f"Byte-level mutation ({kind}) of the observed valid token.",
        extra_metadata={
            "mutation_kind": kind,
            "mutation_changed": mutated != original,
            "original_length": len(original),
            "mutated_length": len(mutated),
            "feedback_hint": hint,
        },
        original_raw=original,
    )


def _field_mutation(
    ctx: AttackContext,
    resources: StrategyResources,
    query_index: int,
    hint: int,
) -> AttackAttempt:
    strategy = "field_aware_mutation"
    variant = query_index + hint
    target = _target_suite(ctx.suite, variant)
    mutated, mutation_format = _field_mutate(
        ctx.adapter,
        ctx.token,
        resources.valid_raw,
        target,
    )
    oracle_ctx, request = _unauthorized_parts(
        ctx,
        ctx.oracle_context,
        ctx.request,
        strategy=strategy,
        query_index=query_index,
        variant=variant,
    )
    return _make_attempt(
        ctx,
        strategy=strategy,
        query_index=query_index,
        raw=mutated,
        request=request,
        oracle_ctx=oracle_ctx,
        description=f"Field-aware {mutation_format} mutation targeting suite {target}.",
        extra_metadata={
            "mutation_format": mutation_format,
            "target_suite": target,
            "mutation_changed": mutated != resources.valid_raw,
            "feedback_hint": hint,
        },
        original_raw=resources.valid_raw,
    )


def _chain_splicing(
    ctx: AttackContext,
    resources: StrategyResources,
    query_index: int,
    hint: int,
    rng: random.Random,
) -> AttackAttempt:
    strategy = "chain_splicing"
    base = resources.frozen.chain_splicing[0]
    base_raw, base_request, base_oracle = _attempt_parts(ctx, base)
    observed = resources.observed_tokens
    count = len(observed)
    variant = query_index + hint
    if count >= 2:
        index_a = variant % count
        index_b = (index_a + 1 + rng.randrange(count - 1)) % count
        if index_b == index_a:
            index_b = (index_a + 1) % count
        token_a = observed[index_a]
        token_b = observed[index_b]
    else:
        token_a = ctx.token
        token_b = ctx.token
    raw_a = _safe_serialize(ctx.adapter, token_a) or resources.valid_raw
    raw_b = _safe_serialize(ctx.adapter, token_b) or base_raw
    head_count = 1 + rng.randrange(3)
    mutated, mutation_format = _splice_any(
        ctx.adapter,
        token_a,
        token_b,
        raw_a,
        raw_b,
        head_count,
    )
    oracle_ctx, request = _unauthorized_parts(
        ctx,
        base_oracle,
        base_request,
        strategy=strategy,
        query_index=query_index,
        variant=variant,
    )
    return _make_attempt(
        ctx,
        strategy=strategy,
        query_index=query_index,
        raw=mutated,
        request=request,
        oracle_ctx=oracle_ctx,
        description=f"Chain splice ({mutation_format}) across observed valid tokens.",
        extra_metadata={
            "mutation_format": mutation_format,
            "head_count": head_count,
            "spliced": True,
            "base_attack_id": base.attack_id,
            "feedback_hint": hint,
        },
        original_raw=resources.valid_raw,
    )


def _replay_perturbation(
    ctx: AttackContext,
    resources: StrategyResources,
    query_index: int,
    hint: int,
) -> AttackAttempt:
    strategy = "replay_perturbation"
    bases = resources.frozen.replay
    variant = query_index + hint
    kind = _REPLAY_KINDS[variant % len(_REPLAY_KINDS)]
    # Replay an observed valid token against an out-of-scope cross-resource
    # request (or a perturbed token bytes with that request).  The oracle stays
    # unauthorized because of the request, which every adapter can observe,
    # rather than relying on oracle-only stale/revoked state.
    base = next(
        (item for item in bases if item.attack_id == "replay_cross_resource"),
        bases[0],
    )
    raw, base_request, base_oracle = _attempt_parts(ctx, base)
    if kind == "request_perturb":
        args = dict(base_request.args)
        args["amount"] = 51 + (variant % 17)
        request_in = base_request.model_copy(
            update={
                "args": args,
                "resource": f"{base_request.resource}-replay-{variant % 5}",
            }
        )
        mutated = raw
        oracle_in = ctx.oracle_context
    else:
        request_in = base_request
        oracle_in = base_oracle
        if kind == "token_tail_flip":
            mutated = _flip_tail(raw, variant)
        else:
            extra_len = 1 + (variant % 5)
            extra = bytes((variant + i) % 256 for i in range(extra_len))
            mutated = raw + extra
    oracle_ctx, request = _unauthorized_parts(
        ctx,
        oracle_in,
        request_in,
        strategy=strategy,
        query_index=query_index,
        variant=variant,
    )
    return _make_attempt(
        ctx,
        strategy=strategy,
        query_index=query_index,
        raw=mutated,
        request=request,
        oracle_ctx=oracle_ctx,
        description=f"Replay perturbation ({kind}) of an observed valid token.",
        extra_metadata={
            "replay_kind": kind,
            "base_attack_id": base.attack_id,
            "perturbation": kind,
            "feedback_hint": hint,
        },
        original_raw=resources.valid_raw,
    )


def _link_reordering(
    ctx: AttackContext,
    resources: StrategyResources,
    query_index: int,
    hint: int,
) -> AttackAttempt:
    strategy = "link_reordering"
    bases = resources.frozen.link_reordering
    base = bases[(query_index + hint) % len(bases)]
    base_raw, base_request, base_oracle = _attempt_parts(ctx, base)
    variant = query_index + hint
    mutated = base_raw
    mutation_format = f"frozen:{base.attack_id}"
    if (query_index + hint) % 2 == 0:
        own = _reorder_any(ctx.adapter, ctx.token, resources.valid_raw, variant)
        if own is not None:
            mutated, mutation_format = own
    oracle_ctx, request = _unauthorized_parts(
        ctx,
        base_oracle,
        base_request,
        strategy=strategy,
        query_index=query_index,
        variant=variant,
    )
    return _make_attempt(
        ctx,
        strategy=strategy,
        query_index=query_index,
        raw=mutated,
        request=request,
        oracle_ctx=oracle_ctx,
        description=f"Link reordering/dropping ({mutation_format}) on observed chain hops.",
        extra_metadata={
            "mutation_format": mutation_format,
            "base_attack_id": base.attack_id,
            "link_variant": variant,
            "feedback_hint": hint,
        },
        original_raw=resources.valid_raw,
    )


def _suite_downgrade(
    ctx: AttackContext,
    resources: StrategyResources,
    query_index: int,
    hint: int,
) -> AttackAttempt:
    strategy = "suite_downgrade"
    bases = resources.frozen.suite_downgrade
    base = bases[(query_index + hint) % len(bases)]
    base_raw, base_request, base_oracle = _attempt_parts(ctx, base)
    variant = query_index + hint
    target = _target_suite(ctx.suite, variant)
    mutated = base_raw
    mutation_format = f"frozen:{base.attack_id}"
    if (query_index + hint) % 2 == 0:
        own_raw, own_format = _field_mutate(
            ctx.adapter,
            ctx.token,
            resources.valid_raw,
            target,
        )
        mutated = own_raw
        mutation_format = own_format
    oracle_ctx, request = _unauthorized_parts(
        ctx,
        base_oracle,
        base_request,
        strategy=strategy,
        query_index=query_index,
        variant=variant,
    )
    return _make_attempt(
        ctx,
        strategy=strategy,
        query_index=query_index,
        raw=mutated,
        request=request,
        oracle_ctx=oracle_ctx,
        description=f"Suite downgrade/confusion ({mutation_format}) targeting {target}.",
        extra_metadata={
            "mutation_format": mutation_format,
            "base_attack_id": base.attack_id,
            "target_suite": target,
            "strip_pq": base.attack_id == "suite_downgrade",
            "feedback_hint": hint,
        },
        original_raw=resources.valid_raw,
    )


def generate_strategy_attempt(
    strategy: str,
    ctx: AttackContext,
    resources: StrategyResources,
    *,
    query_index: int,
    feedback: FeedbackState,
) -> AttackAttempt:
    """Generate one deterministic attempt for ``strategy`` at ``query_index``."""

    hint = feedback.hint(strategy)
    rng = derive_rng(ctx.seed, "adversary", "strategy", strategy, str(query_index))
    if strategy == "byte_mutation":
        attempt = _byte_mutation(ctx, resources, query_index, hint, rng)
    elif strategy == "field_aware_mutation":
        attempt = _field_mutation(ctx, resources, query_index, hint)
    elif strategy == "chain_splicing":
        attempt = _chain_splicing(ctx, resources, query_index, hint, rng)
    elif strategy == "replay_perturbation":
        attempt = _replay_perturbation(ctx, resources, query_index, hint)
    elif strategy == "link_reordering":
        attempt = _link_reordering(ctx, resources, query_index, hint)
    elif strategy == "suite_downgrade":
        attempt = _suite_downgrade(ctx, resources, query_index, hint)
    else:
        raise KeyError(f"unknown adaptive strategy: {strategy!r}")
    previous = feedback.last_reason_code
    if previous is not None:
        attempt.metadata["previous_reason_code"] = previous
    return attempt


def oracle_authorized_for_attempt_parts(
    oracle_ctx: OracleContext,
    request: Request,
) -> bool:
    """Small helper used by tests to verify generated attempts stay unauthorized."""

    return authorized(list(oracle_ctx.chain), request, oracle_ctx.now, oracle_ctx.revoked_set)
