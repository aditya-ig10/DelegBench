"""Canonical JSON, base64, hashing and token wire helpers for VDAP."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json

from pydantic import JsonValue

WIRE_VERSION = 1


def canonical_json(value: object) -> bytes:
    """Deterministic UTF-8 canonical JSON (sorted keys, compact separators)."""

    try:
        text = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise ValueError("value is not canonical-JSON encodable") from exc
    return text.encode("utf-8")


def b64encode_bytes(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64decode_strict(value: str) -> bytes:
    try:
        raw = value.encode("ascii")
        return base64.b64decode(raw, validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise ValueError("invalid base64") from exc


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def link_hash(link: dict[str, JsonValue]) -> str:
    """Hash of a full public link including its signature."""

    return sha256_hex(canonical_json(link))


def link_without_signature(link: dict[str, JsonValue]) -> dict[str, JsonValue]:
    return {key: value for key, value in link.items() if key != "signature" and key != "sig"}


def load_wire_object(raw: bytes) -> dict[str, JsonValue]:
    """Parse one wire object; callers handle non-canonical link values."""

    try:
        text = raw.decode("utf-8")
        parsed = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError("malformed VDAP token encoding") from exc
    if not isinstance(parsed, dict):
        raise ValueError("VDAP token must be a JSON object")
    return parsed


def as_json_dict(value: JsonValue, label: str) -> dict[str, JsonValue]:
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be an object")
    return value
