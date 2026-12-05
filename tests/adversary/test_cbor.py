"""Tests for the adversary's minimal CBOR field-mutation codec."""

from __future__ import annotations

import pytest

from delegbench.adversary.cbor import CBORError, decode, encode


def test_cbor_round_trips_supported_values() -> None:
    values: list[object] = [
        0,
        23,
        24,
        255,
        256,
        65_535,
        65_536,
        2**40,
        -1,
        -24,
        -25,
        -1000,
        b"",
        b"\x00\xffbytes",
        "",
        "hello",
        True,
        False,
        None,
        1.5,
        [1, "two", b"three", None],
        {"suite": "ed25519", "scope": {"resource": "org/**", "actions": ["read"]}},
    ]
    for value in values:
        assert decode(encode(value)) == value


def test_cbor_decode_rejects_malformed_input() -> None:
    for raw in (b"", b"\x18", b"\x19\x00", b"\x44abc", b"\x01\x02"):
        with pytest.raises(CBORError):
            decode(raw)


def test_cbor_encode_rejects_unsupported_values() -> None:
    with pytest.raises(CBORError):
        encode(object())
    with pytest.raises(CBORError):
        encode({1: "non-text-key"})
