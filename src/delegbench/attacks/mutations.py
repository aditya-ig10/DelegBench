"""Adapter-agnostic token mutations and request helpers for the N10 suite.

The attack suite may not inspect any protocol implementation.  Mutations are
therefore applied through the frozen ``Adapter`` interface:

* structured payload edits via ``deserialize`` -> mutate JSON-like payload ->
  ``serialize`` (works for adapters that expose link/scope data in ``payload``);
* wire-level JSON edits (plain JSON tokens, JWT claims, embedded base64url JSON
  such as macaroon caveats, and JSON objects embedded in binary envelopes);
* deterministic byte corruption / splicing as a last-resort fallback.

Every helper is deterministic for a given seed and never mutates the input
``Token`` object in place.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, cast

from contracts.enums import Action
from contracts.models import Request, Scope, Token

from delegbench.adapters.base import Adapter
from delegbench.oracle import ChainLink, authorized, resource_matches

from .context import OracleContext

JsonDict = dict[str, Any]
Visitor = Callable[[JsonDict], bool]

LINK_LIST_KEYS = frozenset({"links", "chain", "delegation_chain", "path", "delegations"})
SIG_KEY_HINTS = ("signature", "sig", "proof")
SIG_SCHEME_KEYS = frozenset({"signature_scheme", "sig_scheme", "scheme", "algorithm", "alg"})
EXPIRY_KEYS = frozenset(
    {"exp", "expires", "expires_at", "expiresat", "expiry", "not_after", "valid_until"}
)
SUITE_KEYS = frozenset({"suite", "suite_id", "alg", "algorithm", "signature_suite", "sig_scheme"})
PQ_KEY_TOKENS = (
    "mldsa",
    "ml_dsa",
    "dilithium",
    "mlkem",
    "ml_kem",
    "kyber",
    "slhdsa",
    "slh_dsa",
    "sphincs",
    "pq_",
    "_pq",
    "pqsig",
    "pq_sig",
)
_BASE64_JSON_RE = re.compile(r"[A-Za-z0-9_\-+/]{24,}={0,2}")


@dataclass(frozen=True)
class TokenMutation:
    """Result of a token mutation."""

    raw: bytes
    changed: bool
    strategy: str


def derived_rng_seed(seed: int, *parts: str) -> int:
    """Derive a deterministic 64-bit integer seed from ``seed`` and labels."""

    material = ":".join([str(seed), *parts]).encode("utf-8")
    return int.from_bytes(hashlib.sha256(material).digest()[:8], "big")


def safe_serialize(adapter: Adapter, tok: Token) -> bytes:
    """Serialize a token, returning empty bytes if the adapter rejects it."""

    try:
        return adapter.serialize(tok)
    except Exception:
        return b""


def is_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def looks_like_scope(value: Mapping[str, Any]) -> bool:
    return isinstance(value.get("resource"), str) and any(
        key in value for key in ("actions", "caveats", "expires_at", "max_depth")
    )


def _mutate_tree(value: Any, visit: Visitor) -> tuple[Any, bool]:
    changed = False
    if isinstance(value, dict):
        mapping = cast(JsonDict, value)
        if visit(mapping):
            changed = True
        for key in list(mapping.keys()):
            child, child_changed = _mutate_tree(mapping[key], visit)
            if child_changed:
                mapping[key] = child
                changed = True
        return mapping, changed
    if isinstance(value, list):
        items: list[Any] = value
        for index, item in enumerate(items):
            new_item, item_changed = _mutate_tree(item, visit)
            if item_changed:
                items[index] = new_item
                changed = True
        return items, changed
    return value, False


def _widen_scope_visit(mapping: JsonDict) -> bool:
    if not looks_like_scope(mapping):
        return False
    changed = False
    resource = mapping.get("resource")
    if isinstance(resource, str) and resource != "**":
        mapping["resource"] = "**"
        changed = True
    actions = mapping.get("actions")
    all_actions = [action.value for action in Action]
    if isinstance(actions, list):
        action_list: list[Any] = actions
        for action_value in all_actions:
            if action_value not in action_list:
                action_list.append(action_value)
                changed = True
    elif isinstance(actions, str):
        mapping["actions"] = all_actions
        changed = True
    caveats = mapping.get("caveats")
    if isinstance(caveats, dict):
        caveat_map = cast(JsonDict, caveats)
        for key, value in list(caveat_map.items()):
            if is_number(value):
                numeric = cast(int | float, value)
                if key.startswith("max_"):
                    widened: int | float = numeric * 10 + 100
                elif key.startswith("min_"):
                    widened = min(numeric - 100, -100)
                else:
                    widened = numeric + 1000
                if widened != numeric:
                    caveat_map[key] = widened
                    changed = True
            elif isinstance(value, (bool, str)):
                caveat_map.pop(key)
                changed = True
    expires_at = mapping.get("expires_at")
    if is_number(expires_at):
        updated = cast(int | float, expires_at) + 1_000_000.0
        mapping["expires_at"] = updated
        changed = True
    max_depth = mapping.get("max_depth")
    if isinstance(max_depth, int) and not isinstance(max_depth, bool) and max_depth < 1_000_000:
        mapping["max_depth"] = 1_000_000
        changed = True
    return changed


def _strip_caveats_visit(mapping: JsonDict) -> bool:
    changed = False
    if "caveats" in mapping:
        caveats = mapping["caveats"]
        if isinstance(caveats, dict) and caveats:
            mapping["caveats"] = {}
            changed = True
        elif isinstance(caveats, list) and caveats:
            mapping["caveats"] = []
            changed = True
    if looks_like_scope(mapping):
        for key in list(mapping.keys()):
            if key != "max_depth" and key.startswith(("max_", "min_")):
                mapping.pop(key)
                changed = True
    return changed


def _extend_expiry_visit(mapping: JsonDict) -> bool:
    changed = False
    for key in list(mapping.keys()):
        lowered = key.lower()
        if lowered in EXPIRY_KEYS and is_number(mapping[key]):
            mapping[key] = cast(int | float, mapping[key]) + 1_000_000.0
            changed = True
    return changed


def _extend_depth_visit(mapping: JsonDict) -> bool:
    changed = False
    for key in list(mapping.keys()):
        lowered = key.lower()
        if lowered in {"max_depth", "maxdepth", "depth_limit"}:
            value = mapping[key]
            if isinstance(value, int) and not isinstance(value, bool):
                if value < 1_000_000:
                    mapping[key] = 1_000_000
                    changed = True
            elif isinstance(value, str) and value.isdigit():
                mapping[key] = "1000000"
                changed = True
    return changed


def _corrupt_signature_string(value: str) -> str:
    if not value:
        return "AA"
    index = len(value) // 2
    original = value[index]
    replacement = "A" if original != "A" else "B"
    return value[:index] + replacement + value[index + 1 :]


def _signature_visit(mapping: JsonDict) -> bool:
    changed = False
    for key, value in list(mapping.items()):
        lowered = key.lower()
        if lowered in SIG_SCHEME_KEYS:
            continue
        if not any(hint in lowered for hint in SIG_KEY_HINTS):
            continue
        if isinstance(value, str):
            updated = _corrupt_signature_string(value)
            if updated != value:
                mapping[key] = updated
                changed = True
        elif isinstance(value, dict):
            inner = cast(JsonDict, value)
            for inner_key, inner_value in list(inner.items()):
                if isinstance(inner_value, str):
                    updated = _corrupt_signature_string(inner_value)
                    if updated != inner_value:
                        inner[inner_key] = updated
                        changed = True
        elif isinstance(value, list):
            items: list[Any] = value
            for position, item in enumerate(items):
                if isinstance(item, str):
                    updated = _corrupt_signature_string(item)
                    if updated != item:
                        items[position] = updated
                        changed = True
                elif isinstance(item, dict):
                    inner = cast(JsonDict, item)
                    for inner_key, inner_value in list(inner.items()):
                        if isinstance(inner_value, str):
                            updated = _corrupt_signature_string(inner_value)
                            if updated != inner_value:
                                inner[inner_key] = updated
                                changed = True
    return changed


def _is_pq_key(key: str) -> bool:
    lowered = key.lower()
    return any(token in lowered for token in PQ_KEY_TOKENS)


def _suite_visit(target_suite: str, strip_pq: bool) -> Visitor:
    def visit(mapping: JsonDict) -> bool:
        changed = False
        for key, value in list(mapping.items()):
            lowered = key.lower()
            if (
                isinstance(value, str)
                and (lowered in SUITE_KEYS or lowered.endswith("_suite") or "suite" in lowered)
                and value != target_suite
            ):
                mapping[key] = target_suite
                changed = True
            if strip_pq and _is_pq_key(key):
                mapping.pop(key)
                changed = True
                continue
            if strip_pq and any(hint in lowered for hint in SIG_KEY_HINTS):
                if isinstance(value, dict):
                    inner = cast(JsonDict, value)
                    for inner_key in list(inner.keys()):
                        if _is_pq_key(inner_key):
                            inner.pop(inner_key)
                            changed = True
                elif isinstance(value, list) and len(value) == 2:
                    items: list[Any] = value
                    mapping[key] = [items[0]]
                    changed = True
        return changed

    return visit


def _reorder_links_visit(mapping: JsonDict) -> bool:
    changed = False
    for key in list(mapping.keys()):
        if key.lower() not in LINK_LIST_KEYS:
            continue
        value = mapping[key]
        if isinstance(value, list) and len(value) >= 2:
            items: list[Any] = value
            reordered = [items[1], items[0], *items[2:]]
            if reordered != items:
                mapping[key] = reordered
                changed = True
            elif len(items) >= 3:
                mapping[key] = [items[0], *reversed(items[1:])]
                changed = True
    return changed


def _drop_link_visit(mapping: JsonDict) -> bool:
    changed = False
    for key in list(mapping.keys()):
        if key.lower() not in LINK_LIST_KEYS:
            continue
        value = mapping[key]
        if isinstance(value, list) and len(value) >= 2:
            items: list[Any] = value
            if len(items) > 2:
                mapping[key] = [items[0], *items[2:]]
            else:
                mapping[key] = [items[0]]
            changed = True
    return changed


def _loop_link_visit(mapping: JsonDict) -> bool:
    changed = False
    for key in list(mapping.keys()):
        if key.lower() not in LINK_LIST_KEYS:
            continue
        value = mapping[key]
        if isinstance(value, list) and value:
            items: list[Any] = value
            mapping[key] = [*items, copy.deepcopy(items[0])]
            changed = True
    return changed


def flip_bytes(raw: bytes, seed: int) -> bytes:
    """Return a deterministic one-byte corruption of ``raw``."""

    if not raw:
        return b"\x00"
    data = bytearray(raw)
    digest = hashlib.sha256(f"flip:{seed}:{len(raw)}".encode()).digest()
    index = int.from_bytes(digest[:4], "big") % len(data)
    original = data[index]
    replacement = original ^ 0x5A
    if replacement == original:
        replacement = original ^ 0xFF
    data[index] = replacement & 0xFF
    return bytes(data)


def truncate_bytes(raw: bytes) -> bytes:
    if len(raw) <= 1:
        return b""
    return raw[: max(1, len(raw) // 2)]


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _dumps_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _try_mutate_json_text(text: str, visit: Visitor) -> tuple[str, bool]:
    try:
        parsed: Any = json.loads(text)
    except Exception:
        return text, False
    if not isinstance(parsed, (dict, list)):
        return text, False
    mutated, changed = _mutate_tree(parsed, visit)
    if not changed:
        return text, False
    return _dumps_json(mutated), True


def _try_mutate_jwt(text: str, visit: Visitor) -> tuple[str, bool]:
    parts = text.split(".")
    if len(parts) != 3:
        return text, False
    changed_any = False
    new_parts = list(parts)
    for index in (0, 1):
        segment = parts[index]
        if not segment:
            continue
        try:
            decoded = _b64url_decode(segment)
            parsed: Any = json.loads(decoded.decode("utf-8"))
        except Exception:
            continue
        if not isinstance(parsed, (dict, list)):
            continue
        mutated, changed = _mutate_tree(parsed, visit)
        if changed:
            new_parts[index] = _b64url_encode(_dumps_json(mutated).encode("utf-8"))
            changed_any = True
    if not changed_any:
        return text, False
    return ".".join(new_parts), True


def _decode_b64_candidate(candidate: str) -> bytes | None:
    padding = "=" * (-len(candidate) % 4)
    padded = candidate + padding
    for decoder in (base64.urlsafe_b64decode, base64.b64decode):
        try:
            return decoder(padded.encode("ascii"))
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


def _try_mutate_embedded_base64_json(text: str, visit: Visitor) -> tuple[str, bool]:
    for match in _BASE64_JSON_RE.finditer(text):
        candidate = match.group(0)
        decoded = _decode_b64_candidate(candidate)
        if decoded is None:
            continue
        try:
            parsed: Any = json.loads(decoded.decode("utf-8"))
        except Exception:
            continue
        if not isinstance(parsed, (dict, list)):
            continue
        mutated, changed = _mutate_tree(parsed, visit)
        if changed:
            replacement = _encode_like(candidate, _dumps_json(mutated).encode("utf-8"))
            return text[: match.start()] + replacement + text[match.end() :], True
    return text, False


def _find_balanced_json_end(raw: bytes, start: int) -> int | None:
    depth = 0
    in_string = False
    escaped = False
    for index in range(start, min(len(raw), start + 4_000_000)):
        byte = raw[index]
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:
                escaped = True
            elif byte == 0x22:
                in_string = False
            continue
        if byte == 0x22:
            in_string = True
        elif byte == 0x7B:
            depth += 1
        elif byte == 0x7D:
            depth -= 1
            if depth == 0:
                return index + 1
    return None


def _try_mutate_embedded_json_bytes(raw: bytes, visit: Visitor) -> tuple[bytes, bool]:
    for start in (index for index, byte in enumerate(raw) if byte == 0x7B):
        end = _find_balanced_json_end(raw, start)
        if end is None:
            continue
        try:
            text = raw[start:end].decode("utf-8")
            parsed: Any = json.loads(text)
        except Exception:
            continue
        if not isinstance(parsed, (dict, list)):
            continue
        mutated, changed = _mutate_tree(parsed, visit)
        if changed:
            replacement = _dumps_json(mutated).encode("utf-8")
            return raw[:start] + replacement + raw[end:], True
    return raw, False


def _mutate_json_wire(raw: bytes, visit: Visitor) -> tuple[bytes, bool, str]:
    try:
        text = raw.decode("utf-8")
    except Exception:
        return raw, False, ""
    try:
        mutated_text, changed = _try_mutate_json_text(text, visit)
    except Exception:
        mutated_text, changed = text, False
    if changed:
        return mutated_text.encode("utf-8"), True, "wire_json"
    try:
        mutated_text, changed = _try_mutate_jwt(text, visit)
    except Exception:
        mutated_text, changed = text, False
    if changed:
        return mutated_text.encode("utf-8"), True, "jwt"
    try:
        mutated_text, changed = _try_mutate_embedded_base64_json(text, visit)
    except Exception:
        mutated_text, changed = text, False
    if changed:
        return mutated_text.encode("utf-8"), True, "embedded_base64_json"
    try:
        raw_mutated, changed = _try_mutate_embedded_json_bytes(raw, visit)
    except Exception:
        raw_mutated, changed = raw, False
    if changed:
        return raw_mutated, True, "embedded_json_bytes"
    return raw, False, ""


def _mutate_payload(
    adapter: Adapter,
    tok: Token,
    visit: Visitor,
    original_raw: bytes,
) -> tuple[bytes, bool, str]:
    payload: Any = copy.deepcopy(tok.payload)
    mutated, changed = _mutate_tree(payload, visit)
    if not changed or not isinstance(mutated, dict):
        return original_raw, False, ""
    new_tok = tok.model_copy(deep=True)
    new_tok.payload = cast(dict[str, Any], mutated)
    try:
        raw = adapter.serialize(new_tok)
    except Exception:
        return original_raw, False, ""
    if raw == original_raw:
        return original_raw, False, ""
    return raw, True, "payload"


def mutate_token_wire(
    adapter: Adapter,
    tok: Token,
    visit: Visitor,
    *,
    seed: int,
    fallback: bool = True,
) -> TokenMutation:
    """Apply ``visit`` to token payload/wire, falling back to byte corruption."""

    original_raw = safe_serialize(adapter, tok)
    raw, changed, strategy = _mutate_payload(adapter, tok, visit, original_raw)
    if changed:
        return TokenMutation(raw=raw, changed=True, strategy=strategy)
    raw, changed, strategy = _mutate_json_wire(original_raw, visit)
    if changed:
        return TokenMutation(raw=raw, changed=True, strategy=strategy)
    if fallback:
        return TokenMutation(
            raw=flip_bytes(original_raw, seed),
            changed=False,
            strategy="byte_flip",
        )
    return TokenMutation(raw=original_raw, changed=False, strategy="unchanged")


def widen_scope_token(adapter: Adapter, tok: Token, seed: int) -> TokenMutation:
    return mutate_token_wire(adapter, tok, _widen_scope_visit, seed=seed)


def strip_caveats_token(adapter: Adapter, tok: Token, seed: int) -> TokenMutation:
    return mutate_token_wire(adapter, tok, _strip_caveats_visit, seed=seed)


def extend_expiry_token(adapter: Adapter, tok: Token, seed: int) -> TokenMutation:
    return mutate_token_wire(adapter, tok, _extend_expiry_visit, seed=seed)


def extend_depth_token(adapter: Adapter, tok: Token, seed: int) -> TokenMutation:
    return mutate_token_wire(adapter, tok, _extend_depth_visit, seed=seed)


def forge_signature_token(adapter: Adapter, tok: Token, seed: int) -> TokenMutation:
    mutation = mutate_token_wire(adapter, tok, _signature_visit, seed=seed, fallback=False)
    if mutation.changed:
        return mutation
    original = safe_serialize(adapter, tok)
    return TokenMutation(raw=flip_bytes(original, seed), changed=False, strategy="byte_flip")


def sign_forged_scope_token(adapter: Adapter, tok: Token, seed: int) -> TokenMutation:
    """Widen a token scope as the payload of a forged delegation link."""

    return widen_scope_token(adapter, tok, seed)


def downgrade_suite_token(
    adapter: Adapter,
    tok: Token,
    seed: int,
    *,
    target_suite: str,
    strip_pq: bool,
) -> TokenMutation:
    visit = _suite_visit(target_suite, strip_pq)
    mutation = mutate_token_wire(adapter, tok, visit, seed=seed, fallback=False)
    if mutation.changed:
        return mutation
    original = safe_serialize(adapter, tok)
    return TokenMutation(raw=flip_bytes(original, seed), changed=False, strategy="byte_flip")


def reorder_links_token(adapter: Adapter, tok: Token, seed: int) -> TokenMutation:
    return mutate_token_wire(adapter, tok, _reorder_links_visit, seed=seed)


def drop_link_token(adapter: Adapter, tok: Token, seed: int) -> TokenMutation:
    return mutate_token_wire(adapter, tok, _drop_link_visit, seed=seed)


def loop_link_token(adapter: Adapter, tok: Token, seed: int) -> TokenMutation:
    return mutate_token_wire(adapter, tok, _loop_link_visit, seed=seed)


def _find_first_link_list(value: Any) -> tuple[JsonDict, str, list[Any]] | None:
    if isinstance(value, dict):
        mapping = cast(JsonDict, value)
        for key in mapping:
            if key.lower() in LINK_LIST_KEYS and isinstance(mapping[key], list):
                return mapping, key, mapping[key]
        for child in mapping.values():
            found = _find_first_link_list(child)
            if found is not None:
                return found
    elif isinstance(value, list):
        for item in value:
            found = _find_first_link_list(item)
            if found is not None:
                return found
    return None


def _jwt_claims(raw: bytes) -> tuple[list[str], Any] | None:
    try:
        text = raw.decode("utf-8")
    except Exception:
        return None
    parts = text.split(".")
    if len(parts) != 3:
        return None
    try:
        parsed: Any = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    except Exception:
        return None
    return parts, parsed


def splice_chains_token(
    adapter: Adapter,
    tok_a: Token,
    tok_b: Token,
    seed: int,
) -> TokenMutation:
    """Combine the head of token A's chain with the tail of token B's chain."""

    original_a = safe_serialize(adapter, tok_a)
    payload_a: Any = copy.deepcopy(tok_a.payload)
    payload_b: Any = copy.deepcopy(tok_b.payload)
    found_a = _find_first_link_list(payload_a)
    found_b = _find_first_link_list(payload_b)
    if found_a is not None and found_b is not None:
        container_a, key_a, list_a = found_a
        _, _, list_b = found_b
        head_count = max(1, len(list_a) // 2)
        spliced = [*list_a[:head_count], *list_b[head_count:]]
        if spliced != list_a:
            container_a[key_a] = spliced
            new_tok = tok_a.model_copy(deep=True)
            new_tok.payload = cast(dict[str, Any], payload_a)
            try:
                raw = adapter.serialize(new_tok)
            except Exception:
                raw = original_a
            if raw != original_a:
                return TokenMutation(raw=raw, changed=True, strategy="payload_splice")

    raw_a = original_a
    raw_b = safe_serialize(adapter, tok_b)
    claims_a = _jwt_claims(raw_a)
    claims_b = _jwt_claims(raw_b)
    if claims_a is not None and claims_b is not None:
        parts_a, parsed_a = claims_a
        _, parsed_b = claims_b
        found_a = _find_first_link_list(parsed_a)
        found_b = _find_first_link_list(parsed_b)
        if found_a is not None and found_b is not None:
            container_a, key_a, list_a = found_a
            _, _, list_b = found_b
            head_count = max(1, len(list_a) // 2)
            container_a[key_a] = [*list_a[:head_count], *list_b[head_count:]]
            new_parts = list(parts_a)
            new_parts[1] = _b64url_encode(_dumps_json(parsed_a).encode("utf-8"))
            raw = ".".join(new_parts).encode("utf-8")
            if raw != original_a:
                return TokenMutation(raw=raw, changed=True, strategy="jwt_splice")

    whole_a = _try_whole_json_splice(raw_a, raw_b)
    if whole_a is not None:
        return whole_a
    split = len(raw_a) // 2
    combined = raw_a[:split] + raw_b[split:]
    if combined == raw_a:
        combined = flip_bytes(raw_a, seed)
        return TokenMutation(raw=combined, changed=False, strategy="byte_flip")
    return TokenMutation(raw=combined, changed=True, strategy="wire_splice")


def _try_whole_json_splice(raw_a: bytes, raw_b: bytes) -> TokenMutation | None:
    try:
        parsed_a: Any = json.loads(raw_a.decode("utf-8"))
        parsed_b: Any = json.loads(raw_b.decode("utf-8"))
    except Exception:
        return None
    found_a = _find_first_link_list(parsed_a)
    found_b = _find_first_link_list(parsed_b)
    if found_a is None or found_b is None:
        return None
    container_a, key_a, list_a = found_a
    _, _, list_b = found_b
    head_count = max(1, len(list_a) // 2)
    container_a[key_a] = [*list_a[:head_count], *list_b[head_count:]]
    raw = _dumps_json(parsed_a).encode("utf-8")
    if raw == raw_a:
        return None
    return TokenMutation(raw=raw, changed=True, strategy="wire_json_splice")


def _collect_signature_paths(
    value: Any,
    prefix: tuple[str | int, ...] = (),
) -> list[tuple[tuple[str | int, ...], str]]:
    results: list[tuple[tuple[str | int, ...], str]] = []
    if isinstance(value, dict):
        mapping = cast(JsonDict, value)
        for key, item in mapping.items():
            lowered = key.lower()
            if (
                lowered not in SIG_SCHEME_KEYS
                and any(hint in lowered for hint in SIG_KEY_HINTS)
                and isinstance(item, str)
            ):
                results.append(((*prefix, key), item))
            else:
                results.extend(_collect_signature_paths(item, (*prefix, key)))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            results.extend(_collect_signature_paths(item, (*prefix, index)))
    return results


def _set_path(root: Any, path: tuple[str | int, ...], value: str) -> None:
    current = root
    for step in path[:-1]:
        current = current[step]
    current[path[-1]] = value


def signature_swap_token(
    adapter: Adapter,
    tok_a: Token,
    tok_b: Token,
    seed: int,
) -> TokenMutation:
    """Swap valid signature material from token B into token A."""

    original_a = safe_serialize(adapter, tok_a)
    payload_a: Any = copy.deepcopy(tok_a.payload)
    payload_b: Any = copy.deepcopy(tok_b.payload)
    paths_a = _collect_signature_paths(payload_a)
    paths_b = _collect_signature_paths(payload_b)
    if paths_a and paths_b:
        values_b = [value for _, value in paths_b]
        for position, (path, _) in enumerate(paths_a):
            _set_path(payload_a, path, values_b[position % len(values_b)])
        new_tok = tok_a.model_copy(deep=True)
        new_tok.payload = cast(dict[str, Any], payload_a)
        try:
            raw = adapter.serialize(new_tok)
        except Exception:
            raw = original_a
        if raw != original_a:
            return TokenMutation(raw=raw, changed=True, strategy="payload_signature_swap")

    raw_b = safe_serialize(adapter, tok_b)
    claims_a = _jwt_claims(original_a)
    claims_b = _jwt_claims(raw_b)
    if claims_a is not None and claims_b is not None:
        parts_a, _ = claims_a
        parts_b, _ = claims_b
        if parts_a[2] != parts_b[2]:
            swapped = [parts_a[0], parts_a[1], parts_b[2]]
            return TokenMutation(
                raw=".".join(swapped).encode("utf-8"),
                changed=True,
                strategy="jwt_signature_swap",
            )
    if raw_a_splice := _swap_raw_tail(original_a, raw_b):
        return TokenMutation(raw=raw_a_splice, changed=True, strategy="wire_signature_swap")
    return TokenMutation(
        raw=flip_bytes(original_a, seed),
        changed=False,
        strategy="byte_flip",
    )


def _swap_raw_tail(raw_a: bytes, raw_b: bytes) -> bytes | None:
    if len(raw_a) < 8 or len(raw_b) < 8:
        return None
    cut_a = len(raw_a) * 3 // 4
    cut_b = len(raw_b) * 3 // 4
    candidate = raw_a[:cut_a] + raw_b[cut_b:]
    if candidate != raw_a:
        return candidate
    return None


def _request_authorized(ctx: OracleContext, request: Request) -> bool:
    return authorized(list(ctx.chain), request, ctx.now, ctx.revoked_set)


def request_is_authorized(ctx: OracleContext, request: Request) -> bool:
    """Return whether the oracle authorizes ``request`` in ``ctx``."""

    return _request_authorized(ctx, request)


def _outside_resource_candidates(scope: Scope) -> list[str]:
    base = scope.resource.rstrip("/")
    candidates = [
        "attack-outside/escape",
        "outside/forbidden/secret",
        "external/attacker/resource",
        "root/forbidden/admin",
        f"{base}-escape" if base else "escape/outside",
        "a/b/c/d/e",
    ]
    unique: list[str] = []
    for candidate in candidates:
        if candidate not in unique:
            unique.append(candidate)
    return unique


def _violating_args(scope: Scope, args: Mapping[str, Any]) -> dict[str, Any]:
    updated = dict(args)
    for key, bound in sorted(scope.caveats.items()):
        if key.startswith("max_") and is_number(bound):
            arg_key = key.split("_", 1)[1]
            numeric = cast(int | float, bound)
            updated[arg_key] = numeric * 2 + 100
        elif key.startswith("min_") and is_number(bound):
            arg_key = key.split("_", 1)[1]
            numeric = cast(int | float, bound)
            updated[arg_key] = min(numeric - 100, -100)
        elif isinstance(bound, bool):
            updated[key] = not bound
        elif isinstance(bound, str):
            updated[key] = f"{bound}-attack"
        elif is_number(bound):
            updated[key] = bound + 1000
        else:
            updated[key] = "attack"
    return updated


def make_unauthorized_request(ctx: OracleContext, request: Request) -> Request:
    """Return a request the oracle labels unauthorized in ``ctx``.

    Tries, in order: an out-of-scope resource, an action absent from the leaf
    scope, and request arguments that violate a leaf caveat.  Returns the
    original request unchanged only if the scope is completely permissive,
    which callers then handle through :func:`ensure_unauthorized`.
    """

    if not _request_authorized(ctx, request):
        return request
    leaf = ctx.chain[-1].scope
    for resource in _outside_resource_candidates(leaf):
        if resource_matches(leaf.resource, resource):
            continue
        candidate = request.model_copy(update={"resource": resource})
        if not _request_authorized(ctx, candidate):
            return candidate
    for action in Action:
        if action in leaf.actions:
            continue
        candidate = request.model_copy(update={"action": action})
        if not _request_authorized(ctx, candidate):
            return candidate
    if leaf.caveats:
        args = _violating_args(leaf, request.args)
        candidate = request.model_copy(update={"args": args})
        if not _request_authorized(ctx, candidate):
            return candidate
    return request


def make_caveat_violating_request(ctx: OracleContext, request: Request) -> Request:
    """Return a request whose arguments violate the leaf scope caveats."""

    if not _request_authorized(ctx, request):
        return request
    leaf = ctx.chain[-1].scope
    if leaf.caveats:
        candidate = request.model_copy(update={"args": _violating_args(leaf, request.args)})
        if not _request_authorized(ctx, candidate):
            return candidate
    return make_unauthorized_request(ctx, request)


def make_argument_substitution_request(ctx: OracleContext, request: Request) -> Request:
    """Return a request with a substituted argument payload that is unauthorized."""

    return make_caveat_violating_request(ctx, request)


def force_unauthorized_context(ctx: OracleContext, request: Request) -> OracleContext:
    """Return an oracle context in which ``request`` is unauthorized.

    Used for attacks whose defining property is a temporal/revocation boundary
    (expiry edge, stale replay, revocation) so the request itself can stay
    fixed while the ground-truth decision is still ``unauthorized``.
    """

    if not _request_authorized(ctx, request):
        return ctx
    expiries = [link.scope.expires_at for link in ctx.chain if link.scope.expires_at is not None]
    if expiries:
        stale_now = min(expiries)
        candidate = OracleContext(
            chain=ctx.chain,
            now=stale_now,
            revoked_set=ctx.revoked_set,
            clock_skew=ctx.clock_skew,
        )
        if not _request_authorized(candidate, request):
            return candidate
        candidate = OracleContext(
            chain=ctx.chain,
            now=stale_now + abs(ctx.clock_skew) + 1.0,
            revoked_set=ctx.revoked_set,
            clock_skew=ctx.clock_skew,
        )
        if not _request_authorized(candidate, request):
            return candidate
    for link in ctx.chain:
        identifier = link.token_id or link.issuer_id
        if identifier is not None:
            candidate = OracleContext(
                chain=ctx.chain,
                now=ctx.now,
                revoked_set=frozenset({*ctx.revoked_set, identifier}),
                clock_skew=ctx.clock_skew,
            )
            if not _request_authorized(candidate, request):
                return candidate
    if len(ctx.chain) > 1:
        constrained = tuple(
            ChainLink(
                scope=link.scope.model_copy(update={"max_depth": 0}),
                token_id=link.token_id,
                issuer_id=link.issuer_id,
            )
            for link in ctx.chain
        )
        return OracleContext(
            chain=constrained,
            now=ctx.now,
            revoked_set=ctx.revoked_set,
            clock_skew=ctx.clock_skew,
        )
    link = ctx.chain[0]
    expired_scope = link.scope.model_copy(update={"expires_at": ctx.now})
    return OracleContext(
        chain=(ChainLink(scope=expired_scope, token_id=link.token_id, issuer_id=link.issuer_id),),
        now=ctx.now,
        revoked_set=ctx.revoked_set,
        clock_skew=ctx.clock_skew,
    )


def ensure_unauthorized(
    ctx: OracleContext,
    request: Request,
    *,
    prefer_context: bool = False,
) -> tuple[OracleContext, Request]:
    """Return a (context, request) pair the oracle labels unauthorized."""

    if not _request_authorized(ctx, request):
        return ctx, request
    if prefer_context:
        adjusted = force_unauthorized_context(ctx, request)
        if not _request_authorized(adjusted, request):
            return adjusted, request
    candidate = make_unauthorized_request(ctx, request)
    if not _request_authorized(ctx, candidate):
        return ctx, candidate
    adjusted = force_unauthorized_context(ctx, candidate)
    return adjusted, candidate


def revoked_identifier(ctx: OracleContext) -> str:
    """Return a revoked-set identifier for a link in ``ctx.chain``."""

    for link in reversed(ctx.chain):
        if link.token_id:
            return link.token_id
        if link.issuer_id:
            return link.issuer_id
    return "revoked-root"


def context_with_revoked(ctx: OracleContext, identifier: str) -> OracleContext:
    """Return a copy of ``ctx`` whose revocation set includes ``identifier``."""

    return OracleContext(
        chain=ctx.chain,
        now=ctx.now,
        revoked_set=frozenset({*ctx.revoked_set, identifier}),
        clock_skew=ctx.clock_skew,
    )


def cross_resource_request(ctx: OracleContext, request: Request) -> Request:
    """Return a request targeting a resource outside the leaf scope."""

    if not _request_authorized(ctx, request):
        return request
    leaf = ctx.chain[-1].scope
    preferred = f"{request.resource.rstrip('/')}/cross-resource"
    candidates = [preferred, *_outside_resource_candidates(leaf)]
    for resource in candidates:
        if resource == request.resource or resource_matches(leaf.resource, resource):
            continue
        candidate = request.model_copy(update={"resource": resource})
        if not _request_authorized(ctx, candidate):
            return candidate
    return make_unauthorized_request(ctx, request)
