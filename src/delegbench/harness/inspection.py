"""Token inspection for the Token Inspector API (N13).

Every adapter exposes a ``deserialize`` method and a generic ``Token`` envelope.
This module turns that into ordered link cards, scope diffs and a raw hex/JSON
fallback without depending on protocol-private internals. Signature validity is
left ``None`` when the inspector cannot verify it from token material alone.
"""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Mapping, Sequence
from typing import Any, cast

from contracts.enums import Action
from contracts.inspection import (
    CaveatChange,
    ScopeDiff,
    TokenInspection,
    TokenLinkInspection,
)
from contracts.models import Scope, Token
from pydantic import JsonValue

from delegbench.harness.systems import create_adapter, validate_system
from delegbench.oracle import is_subset


def _safe_json(raw: bytes) -> dict[str, JsonValue] | None:
    try:
        value = json.loads(raw.decode("utf-8"))
    except Exception:
        return None
    if isinstance(value, dict):
        return cast(dict[str, JsonValue], value)
    return None


def _as_dict(value: object) -> Mapping[str, Any]:
    if isinstance(value, dict):
        return cast(Mapping[str, Any], value)
    return {}


def _as_list(value: object) -> list[object]:
    if isinstance(value, list):
        return cast(list[object], value)
    return []


def _b64url_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    try:
        return base64.urlsafe_b64decode(text + pad)
    except Exception:
        return b""


def _b64_any_decode(text: str) -> bytes:
    try:
        return base64.b64decode(text, validate=True)
    except Exception:
        return _b64url_decode(text)


def _parse_scope_mapping(mapping: Mapping[str, Any]) -> Scope | None:
    resource = mapping.get("resource")
    if not isinstance(resource, str):
        resources = mapping.get("resources")
        if not isinstance(resources, list) or not resources:
            return None
        resource = str(resources[-1])
    actions_raw = mapping.get("actions")
    if not isinstance(actions_raw, list):
        return None
    action_values = {"read", "write", "delete", "invoke"}
    actions: set[Action] = set()
    for action in actions_raw:
        if isinstance(action, str) and action in action_values:
            actions.add(Action(action))
    if not actions:
        return None
    caveats_raw = _as_dict(mapping.get("caveats"))
    caveats: dict[str, int | float | str | bool] = {}
    for key, value in caveats_raw.items():
        if isinstance(key, str) and isinstance(value, (bool, int, float, str)):
            caveats[key] = value
    expires = mapping.get("expires_at")
    if not isinstance(expires, (int, float)) or isinstance(expires, bool):
        expires = None
    max_depth = mapping.get("max_depth")
    if not isinstance(max_depth, int) or isinstance(max_depth, bool):
        max_depth = None
    try:
        return Scope(
            resource=resource,
            actions=actions,
            caveats=caveats,
            expires_at=float(expires) if expires is not None else None,
            max_depth=max_depth,
        )
    except Exception:
        return None


def _scope_diff(parent: Scope, child: Scope) -> ScopeDiff:
    caveat_changes: list[CaveatChange] = []
    for name in sorted(set(parent.caveats) | set(child.caveats)):
        parent_value = parent.caveats.get(name)
        child_value = child.caveats.get(name)
        if parent_value != child_value:
            caveat_changes.append(
                CaveatChange(
                    name=name,
                    parent=cast(JsonValue, parent_value),
                    child=cast(JsonValue, child_value),
                )
            )
    added_actions = sorted(child.actions - parent.actions, key=lambda item: item.value)
    removed_actions = sorted(parent.actions - child.actions, key=lambda item: item.value)
    if parent.expires_at is None:
        expiry_ok: bool | None = True
    elif child.expires_at is None:
        expiry_ok = False
    else:
        expiry_ok = child.expires_at <= parent.expires_at
    if parent.max_depth is None:
        depth_ok: bool | None = True
    elif child.max_depth is None:
        depth_ok = False
    else:
        depth_ok = child.max_depth <= parent.max_depth
    narrowing_ok = bool(is_subset(child, parent))
    return ScopeDiff(
        narrowing_ok=narrowing_ok,
        parent_resource=parent.resource,
        child_resource=child.resource,
        added_actions=added_actions,
        removed_actions=removed_actions,
        caveat_changes=caveat_changes,
        parent_expires_at=parent.expires_at,
        child_expires_at=child.expires_at,
        expiry_ok=expiry_ok,
        parent_max_depth=parent.max_depth,
        child_max_depth=child.max_depth,
        depth_ok=depth_ok,
    )


def _coerce_float(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def _coerce_int(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _link_from_mapping(
    index: int,
    mapping: Mapping[str, Any],
    *,
    default_scope: Scope | None = None,
) -> TokenLinkInspection:
    scope = _parse_scope_mapping(_as_dict(mapping.get("scope"))) or default_scope
    if scope is None and ("resource" in mapping or "resources" in mapping):
        # Macaroon/Biscuit caveat blobs embed scope objects directly rather
        # than nesting them under a ``scope`` key.
        scope = _parse_scope_mapping(mapping)
    if scope is None:
        nested_scope = _as_dict(_as_dict(mapping.get("aip_bench")).get("scope"))
        scope = _parse_scope_mapping(nested_scope)
    issuer = mapping.get("iss") or mapping.get("issuer") or mapping.get("delegator_pk")
    subject = mapping.get("sub") or mapping.get("subject") or mapping.get("delegate_pk")
    jti_raw = mapping.get("jti") or mapping.get("nonce") or mapping.get("node_id")
    jti = jti_raw if isinstance(jti_raw, str) else None
    parent_hash = mapping.get("parent_hash") or mapping.get("prev") or mapping.get("parent_node_id")
    depth = _coerce_int(mapping.get("depth"))
    if depth is None and "index" in mapping:
        depth = _coerce_int(mapping.get("index"))
    not_before = _coerce_float(
        mapping.get("not_before", mapping.get("iat", mapping.get("issued_at")))
    )
    expires = scope.expires_at if scope is not None else None
    if expires is None:
        expires = _coerce_float(mapping.get("exp", mapping.get("expires_at")))
    max_depth = scope.max_depth if scope is not None else _coerce_int(mapping.get("max_depth"))
    return TokenLinkInspection(
        index=index,
        issuer=issuer if isinstance(issuer, str) else None,
        subject=subject if isinstance(subject, str) else None,
        scope=scope,
        not_before=not_before,
        expires_at=expires,
        depth=depth if depth is not None else index,
        max_depth=max_depth,
        jti=jti,
        parent_hash=parent_hash if isinstance(parent_hash, str) else None,
        signature_valid=None,
        signature_algorithm=(
            mapping.get("suite") if isinstance(mapping.get("suite"), str) else None
        ),
    )


def _decode_jwt_links(text: str) -> tuple[list[Mapping[str, Any]], str | None]:
    parts = text.split(".")
    if len(parts) < 2:
        return [], None
    claims_raw = _safe_json(_b64url_decode(parts[1]))
    if claims_raw is None:
        return [], None
    claims = _as_dict(claims_raw)
    suite = None
    header = _safe_json(_b64url_decode(parts[0]))
    if header is not None:
        alg = _as_dict(header).get("alg")
        if isinstance(alg, str):
            suite = alg
    raw_links = _as_list(claims.get("chain")) or _as_list(claims.get("links"))
    links: list[Mapping[str, Any]] = []
    for item in raw_links:
        mapping = _as_dict(item)
        if mapping:
            links.append(mapping)
    if not links and ("scope" in claims or "aip_bench" in claims):
        links.append(claims)
    return links, suite


def _capweave_links(token: Token) -> tuple[list[Mapping[str, Any]], str | None]:
    payload = _as_dict(token.payload)
    raw = payload.get("capweave")
    if not isinstance(raw, str):
        return [], None
    try:
        decoded = json.loads(raw)
    except Exception:
        return [], None
    if not isinstance(decoded, dict):
        return [], None
    links: list[Mapping[str, Any]] = []
    for item in _as_list(decoded.get("links")):
        mapping = _as_dict(item)
        if not mapping:
            continue
        scope_map = _as_dict(mapping.get("scope"))
        if not scope_map:
            node_id = mapping.get("node_id")
            if isinstance(node_id, str) and "." in node_id:
                meta = _safe_json(_b64url_decode(node_id.split(".", 1)[1]))
                if meta is not None:
                    meta_map = _as_dict(meta)
                    scope_map = {
                        "resource": meta_map.get("r"),
                        "actions": meta_map.get("a"),
                        "caveats": meta_map.get("c"),
                        "expires_at": meta_map.get("e"),
                        "max_depth": meta_map.get("d"),
                    }
        if scope_map:
            links.append({**mapping, "scope": scope_map})
        else:
            links.append(mapping)
    return links, token.suite


def _a1_links(token: Token) -> tuple[list[Mapping[str, Any]], str | None]:
    payload = _as_dict(token.payload)
    raw = payload.get("a1_chain")
    if not isinstance(raw, str):
        return [], None
    try:
        decoded = json.loads(raw)
    except Exception:
        return [], None
    links: list[Mapping[str, Any]] = []
    for item in _as_list(_as_dict(decoded).get("certs")):
        mapping = _as_dict(item)
        if not mapping:
            continue
        scope_proof = _as_dict(mapping.get("scope_proof"))
        scope_map = _as_dict(scope_proof.get("scope"))
        candidate = dict(mapping)
        if scope_map:
            candidate["scope"] = scope_map
        links.append(candidate)
    return links, token.suite


def _aip_links(token: Token) -> tuple[list[Mapping[str, Any]], str | None]:
    payload = _as_dict(token.payload)
    raw = payload.get("aip_chain")
    if not isinstance(raw, str):
        return [], None
    links: list[Mapping[str, Any]] = []
    suite = None
    for segment in raw.split("~"):
        parts = segment.split(".")
        if len(parts) < 2:
            continue
        header = _safe_json(_b64url_decode(parts[0]))
        if header is not None and suite is None:
            alg = _as_dict(header).get("alg")
            if isinstance(alg, str):
                suite = alg
        claims = _safe_json(_b64url_decode(parts[1]))
        if claims is None:
            continue
        mapping = _as_dict(claims)
        bench_scope = _as_dict(_as_dict(mapping.get("aip_bench")).get("scope"))
        candidate = dict(mapping)
        if bench_scope:
            candidate["scope"] = bench_scope
        links.append(candidate)
    return links, suite or token.suite


def _embedded_scope_objects(raw: bytes) -> list[Mapping[str, Any]]:
    """Extract JSON scope objects embedded in a binary/b64 caveat blob."""

    text = raw.decode("utf-8", errors="ignore")
    decoder = json.JSONDecoder()
    links: list[Mapping[str, Any]] = []
    position = 0
    while position < len(text):
        start = text.find("{", position)
        if start < 0:
            break
        try:
            parsed, end = decoder.raw_decode(text, start)
        except Exception:
            position = start + 1
            continue
        if isinstance(parsed, dict) and isinstance(parsed.get("actions"), list):
            links.append(cast(Mapping[str, Any], parsed))
            position = end
        else:
            position = start + 1
    return links


def _decoded_links_from_blob(text: str) -> list[Mapping[str, Any]]:
    raw = _b64_any_decode(text)
    links = _embedded_scope_objects(raw)
    if links:
        return links
    # Macaroon caveats contain base64url JSON after a recognizable prefix.
    for match in re.finditer(rb"delegbench:link:v1:([A-Za-z0-9_\-]+)", raw):
        parsed = _safe_json(_b64url_decode(match.group(1).decode("ascii")))
        if parsed is not None:
            links.append(_as_dict(parsed))
    return links


def _extract_links(token: Token) -> tuple[list[Mapping[str, Any]], str | None]:
    payload = _as_dict(token.payload)
    if token.system == "vdap":
        return [_as_dict(item) for item in _as_list(payload.get("links"))], token.suite
    if token.system == "rfc8693":
        jwt = payload.get("jwt")
        if isinstance(jwt, str):
            links, suite = _decode_jwt_links(jwt)
            return links, token.suite or suite
    if token.system == "capweave":
        links, suite = _capweave_links(token)
        if links:
            return links, suite
    if token.system == "a1":
        links, suite = _a1_links(token)
        if links:
            return links, suite
    if token.system == "aip_reimpl":
        links, suite = _aip_links(token)
        if links:
            return links, suite
    if token.system in {"macaroon", "biscuit"}:
        key = "macaroon" if token.system == "macaroon" else "biscuit"
        raw = payload.get(key)
        if isinstance(raw, str):
            links = _decoded_links_from_blob(raw)
            if links:
                return links, token.suite
    raw_links = payload.get("links") or payload.get("chain")
    if isinstance(raw_links, list):
        return [_as_dict(item) for item in raw_links], token.suite
    return [], token.suite


def _token_payload_json(token: Token) -> dict[str, JsonValue]:
    try:
        dumped = token.model_dump(mode="json")
    except Exception:
        return {}
    payload = dumped.get("payload")
    if isinstance(payload, dict):
        return cast(dict[str, JsonValue], payload)
    return {}


def inspect_token_bytes(system: str, raw: bytes) -> TokenInspection:
    """Deserialize and inspect one token; raises ``ValueError`` for unknown system."""

    adapter = create_adapter(system)
    if not raw:
        return TokenInspection(
            system=system,
            suite=None,
            links=[],
            failing_step="decode",
            reason_code="malformed_token",
            total_bytes=0,
            generic_hex="",
            generic_json=None,
        )
    try:
        token = adapter.deserialize(raw)
    except Exception:
        return TokenInspection(
            system=system,
            suite=None,
            links=[],
            failing_step="deserialize",
            reason_code="malformed_token",
            total_bytes=len(raw),
            generic_hex=raw.hex(),
            generic_json=_safe_json(raw),
        )
    mappings, suite = _extract_links(token)
    link_inspections: list[TokenLinkInspection] = []
    previous_scope: Scope | None = None
    failures: list[str] = []
    for index, mapping in enumerate(mappings):
        item = _link_from_mapping(index, mapping)
        if item.signature_algorithm is None:
            item = item.model_copy(update={"signature_algorithm": suite or token.suite})
        if index < len(token.link_bytes):
            item = item.model_copy(update={"link_bytes": token.link_bytes[index]})
        if previous_scope is not None and item.scope is not None:
            diff = _scope_diff(previous_scope, item.scope)
            item = item.model_copy(update={"scope_diff_from_parent": diff})
            if not diff.narrowing_ok:
                item = item.model_copy(update={"failing_reason_codes": ["scope_not_narrower"]})
                failures.append("scope_not_narrower")
        if item.scope is not None:
            previous_scope = item.scope
        link_inspections.append(item)
    failing_step = None
    reason_code = None
    if failures:
        failing_step = "attenuation"
        reason_code = failures[0]
    return TokenInspection(
        system=system,
        suite=suite or token.suite,
        links=link_inspections,
        failing_step=failing_step,
        reason_code=reason_code,
        total_bytes=len(raw),
        generic_hex=raw.hex(),
        generic_json=_token_payload_json(token),
    )


def inspect_token_b64(system: str, token_b64: str) -> TokenInspection:
    """Decode standard base64 token bytes and inspect them."""

    validate_system(system)
    try:
        raw = base64.b64decode(token_b64, validate=True)
    except Exception:
        return TokenInspection(
            system=system,
            suite=None,
            links=[],
            failing_step="base64",
            reason_code="malformed_token",
            total_bytes=0,
            generic_hex=None,
            generic_json=None,
        )
    return inspect_token_bytes(system, raw)


def link_bytes_for(token: Token) -> Sequence[int]:
    """Return the token's per-link byte lengths (helper for tests/tools)."""

    return list(token.link_bytes)
