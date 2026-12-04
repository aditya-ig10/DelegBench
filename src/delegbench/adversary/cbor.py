"""Minimal deterministic CBOR codec for field-aware mutation tests.

Supports the subset of RFC 8949 needed for token payloads: unsigned and
negative integers, byte strings, text strings, arrays, maps, tags, booleans,
null and IEEE-754 floats. This is a serialization helper only; it performs no
cryptography.
"""

from __future__ import annotations

import struct
from typing import Any, cast

__all__ = ["CBORError", "decode", "encode"]


class CBORError(ValueError):
    """Raised when bytes are not valid supported CBOR."""


def _read_uint(data: bytes, offset: int, additional: int) -> tuple[int, int]:
    if additional < 24:
        return additional, offset
    if additional == 24:
        if offset + 1 > len(data):
            raise CBORError("truncated uint8")
        return data[offset], offset + 1
    if additional == 25:
        if offset + 2 > len(data):
            raise CBORError("truncated uint16")
        return int.from_bytes(data[offset : offset + 2], "big"), offset + 2
    if additional == 26:
        if offset + 4 > len(data):
            raise CBORError("truncated uint32")
        return int.from_bytes(data[offset : offset + 4], "big"), offset + 4
    if additional == 27:
        if offset + 8 > len(data):
            raise CBORError("truncated uint64")
        return int.from_bytes(data[offset : offset + 8], "big"), offset + 8
    raise CBORError(f"unsupported additional info {additional}")


def _decode_one(data: bytes, offset: int) -> tuple[object, int]:
    if offset >= len(data):
        raise CBORError("unexpected end of CBOR data")
    initial = data[offset]
    offset += 1
    major = initial >> 5
    additional = initial & 0x1F
    if major == 0:
        value, offset = _read_uint(data, offset, additional)
        return value, offset
    if major == 1:
        value, offset = _read_uint(data, offset, additional)
        return -1 - value, offset
    if major in (2, 3):
        length, offset = _read_uint(data, offset, additional)
        end = offset + length
        if end > len(data):
            raise CBORError("truncated string")
        raw = data[offset:end]
        if major == 2:
            return bytes(raw), end
        try:
            return raw.decode("utf-8"), end
        except UnicodeDecodeError as exc:
            raise CBORError("invalid utf-8 text string") from exc
    if major == 4:
        length, offset = _read_uint(data, offset, additional)
        items: list[object] = []
        for _ in range(length):
            item, offset = _decode_one(data, offset)
            items.append(item)
        return items, offset
    if major == 5:
        length, offset = _read_uint(data, offset, additional)
        mapping: dict[str, object] = {}
        for _ in range(length):
            key, offset = _decode_one(data, offset)
            item_value, offset = _decode_one(data, offset)
            if not isinstance(key, str):
                raise CBORError("only text map keys are supported")
            mapping[key] = item_value
        return mapping, offset
    if major == 6:
        _, offset = _read_uint(data, offset, additional)
        return _decode_one(data, offset)
    if major == 7:
        if additional == 20:
            return False, offset
        if additional == 21:
            return True, offset
        if additional == 22:
            return None, offset
        if additional == 25:
            if offset + 2 > len(data):
                raise CBORError("truncated float16")
            return struct.unpack(">e", data[offset : offset + 2])[0], offset + 2
        if additional == 26:
            if offset + 4 > len(data):
                raise CBORError("truncated float32")
            return struct.unpack(">f", data[offset : offset + 4])[0], offset + 4
        if additional == 27:
            if offset + 8 > len(data):
                raise CBORError("truncated float64")
            return struct.unpack(">d", data[offset : offset + 8])[0], offset + 8
        if additional < 24:
            return None, offset
        raise CBORError(f"unsupported simple value {additional}")
    raise CBORError(f"unsupported major type {major}")


def decode(data: bytes) -> object:
    """Decode one complete CBOR item; trailing bytes raise :class:`CBORError`."""

    value, offset = _decode_one(data, 0)
    if offset != len(data):
        raise CBORError("trailing bytes after CBOR item")
    return value


def _head(major: int, value: int) -> bytes:
    if value < 0:
        raise CBORError("negative length")
    base = major << 5
    if value < 24:
        return bytes([base | value])
    if value < 0x100:
        return bytes([base | 24, value])
    if value < 0x10000:
        return bytes([base | 25]) + value.to_bytes(2, "big")
    if value < 0x100000000:
        return bytes([base | 26]) + value.to_bytes(4, "big")
    return bytes([base | 27]) + value.to_bytes(8, "big")


def encode(value: object) -> bytes:
    """Deterministically encode a supported Python value as CBOR."""

    if value is None:
        return bytes([0xE0 | 22])
    if isinstance(value, bool):
        return bytes([0xE0 | (21 if value else 20)])
    if isinstance(value, int):
        if value >= 0:
            return _head(0, value)
        return _head(1, -1 - value)
    if isinstance(value, float):
        return bytes([0xE0 | 27]) + struct.pack(">d", value)
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        return _head(2, len(raw)) + raw
    if isinstance(value, str):
        encoded = value.encode("utf-8")
        return _head(3, len(encoded)) + encoded
    if isinstance(value, (list, tuple)):
        items = cast(list[object] | tuple[object, ...], value)
        return _head(4, len(items)) + b"".join(encode(item) for item in items)
    if isinstance(value, dict):
        mapping = cast(dict[Any, object], value)
        chunks = [_head(5, len(mapping))]
        for key, item in mapping.items():
            if not isinstance(key, str):
                raise CBORError("only text map keys are supported")
            chunks.append(encode(key))
            chunks.append(encode(item))
        return b"".join(chunks)
    raise CBORError(f"cannot encode {type(value).__name__} as CBOR")
