"""Length-prefixed component encoding for hybrid keys and signatures."""

from __future__ import annotations

import struct
from collections.abc import Sequence
from typing import Final

LENGTH_PREFIX_BYTES: Final[int] = 4


def encode_components(*parts: bytes) -> bytes:
    """Encode components as ``[u32 len | bytes]`` repeated in order."""
    chunks: list[bytes] = []
    for part in parts:
        data = bytes(part)
        if len(data) > 0xFFFFFFFF:
            raise ValueError("component too large for a 32-bit length prefix")
        chunks.append(struct.pack(">I", len(data)))
        chunks.append(data)
    return b"".join(chunks)


def decode_components(blob: bytes, expected_count: int) -> list[bytes] | None:
    """Decode exactly ``expected_count`` length-prefixed components.

    Returns ``None`` on truncated input, malformed lengths or trailing bytes.
    """
    if expected_count < 0:
        raise ValueError("expected_count must be non-negative")
    data = bytes(blob)
    parts: list[bytes] = []
    offset = 0
    for _ in range(expected_count):
        if offset + LENGTH_PREFIX_BYTES > len(data):
            return None
        (length,) = struct.unpack_from(">I", data, offset)
        offset += LENGTH_PREFIX_BYTES
        if offset + length > len(data):
            return None
        parts.append(data[offset : offset + length])
        offset += length
    if offset != len(data):
        return None
    return parts


def encoded_size(component_sizes: Sequence[int]) -> int:
    """Size of the encoded form for fixed-size components."""
    return sum(LENGTH_PREFIX_BYTES + size for size in component_sizes)
