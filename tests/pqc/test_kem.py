"""Hybrid X25519 + ML-KEM-768 KEM and AES-256-GCM sealed envelope tests."""

from __future__ import annotations

import pytest

from delegbench.pqc import kem
from delegbench.pqc.encoding import decode_components, encode_components
from delegbench.pqc.errors import KemDecryptionError, KemError


def _parts(blob: bytes) -> list[bytes]:
    assert blob.startswith(kem.KEM_MAGIC)
    parts = decode_components(blob[len(kem.KEM_MAGIC) :], 4)
    assert parts is not None
    return parts


def _blob_from(parts: list[bytes]) -> bytes:
    return kem.KEM_MAGIC + encode_components(*parts)


def test_kem_sizes_match_fips_mlkem768() -> None:
    public_key, secret_key = kem.generate_keypair()
    assert len(public_key) == 1224
    assert len(secret_key) == 2440
    assert kem.kem_sizes().model_dump() == {
        "pk_bytes": 1224,
        "ciphertext_bytes": 1128,
        "shared_secret_bytes": 32,
    }
    shared_key, encapsulation = kem.encapsulate(public_key)
    assert len(shared_key) == 32
    assert len(encapsulation) == 1128
    assert len(kem.decapsulate(secret_key, encapsulation)) == 32
    assert kem.KEM_COMPONENTS == ("X25519", "ML-KEM-768", "HKDF-SHA256", "AES-256-GCM")


def test_encapsulate_decapsulate_agree_and_are_randomized() -> None:
    public_key, secret_key = kem.generate_keypair()
    first_key, first_encapsulation = kem.encapsulate(public_key)
    second_key, second_encapsulation = kem.encapsulate(public_key)
    assert first_key == kem.decapsulate(secret_key, first_encapsulation)
    assert second_key == kem.decapsulate(secret_key, second_encapsulation)
    assert first_key != second_key
    assert first_encapsulation != second_encapsulation


@pytest.mark.parametrize(
    ("plaintext", "aad"),
    [
        (b"", b""),
        (b"hello", b""),
        (b"\x00" * 64, b"aad"),
        (bytes(range(256)) * 4, b"delegbench envelope"),
    ],
)
def test_seal_open_round_trip(plaintext: bytes, aad: bytes) -> None:
    public_key, secret_key = kem.generate_keypair()
    blob = kem.seal(public_key, plaintext, aad)
    assert kem.open(secret_key, blob, aad) == plaintext


def test_seal_is_randomized() -> None:
    public_key, secret_key = kem.generate_keypair()
    first = kem.seal(public_key, b"same message", b"aad")
    second = kem.seal(public_key, b"same message", b"aad")
    assert first != second
    assert kem.open(secret_key, first, b"aad") == b"same message"
    assert kem.open(secret_key, second, b"aad") == b"same message"


def test_wrong_aad_fails() -> None:
    public_key, secret_key = kem.generate_keypair()
    blob = kem.seal(public_key, b"secret", b"right-aad")
    assert kem.open(secret_key, blob, b"right-aad") == b"secret"
    with pytest.raises(KemDecryptionError):
        kem.open(secret_key, blob, b"wrong-aad")
    with pytest.raises(KemDecryptionError):
        kem.open(secret_key, blob, b"")


@pytest.mark.parametrize("part_index", [0, 1, 2, 3])
def test_tampering_any_envelope_part_fails(part_index: int) -> None:
    public_key, secret_key = kem.generate_keypair()
    blob = kem.seal(public_key, b"authenticated payload", b"aad")
    parts = _parts(blob)
    modified = list(parts)
    component = bytearray(modified[part_index])
    component[len(component) // 2] ^= 0x01
    modified[part_index] = bytes(component)
    with pytest.raises(KemDecryptionError):
        kem.open(secret_key, _blob_from(modified), b"aad")


def test_malformed_and_truncated_envelopes_fail() -> None:
    public_key, secret_key = kem.generate_keypair()
    blob = kem.seal(public_key, b"payload", b"aad")
    bad_blobs = [
        b"",
        b"nope",
        b"XXXXXX" + blob[len(kem.KEM_MAGIC) :],
        blob[:-1],
        blob + b"\x00",
    ]
    for bad in bad_blobs:
        with pytest.raises(KemDecryptionError):
            kem.open(secret_key, bad, b"aad")


def test_wrong_gateway_key_fails() -> None:
    public_key, secret_key = kem.generate_keypair()
    _, other_secret_key = kem.generate_keypair()
    blob = kem.seal(public_key, b"payload", b"aad")
    assert kem.open(secret_key, blob, b"aad") == b"payload"
    with pytest.raises(KemDecryptionError):
        kem.open(other_secret_key, blob, b"aad")


def test_sealed_envelope_breakdown_matches_blob() -> None:
    public_key, secret_key = kem.generate_keypair()
    plaintext = b"token chain bytes"
    aad = b"aad"
    envelope = kem.seal_envelope(public_key, plaintext, aad)
    assert envelope.x25519_share_bytes == 32
    assert envelope.mlkem_ciphertext_bytes == 1088
    assert envelope.aead_ciphertext_bytes == len(plaintext) + 16
    expected_blob_bytes = (
        len(kem.KEM_MAGIC)
        + 4
        + envelope.x25519_share_bytes
        + 4
        + envelope.mlkem_ciphertext_bytes
        + 4
        + len(envelope.nonce)
        + 4
        + envelope.aead_ciphertext_bytes
    )
    assert len(envelope.blob) == expected_blob_bytes
    parts = _parts(envelope.blob)
    assert parts == [
        envelope.x25519_share,
        envelope.mlkem_ciphertext,
        envelope.nonce,
        envelope.aead_ciphertext,
    ]
    assert kem.open(secret_key, envelope.blob, aad) == plaintext


def test_malformed_keys_and_encapsulation_fail_loudly() -> None:
    public_key, secret_key = kem.generate_keypair()
    with pytest.raises(KemError):
        kem.encapsulate(b"not-a-public-key")
    with pytest.raises(KemError):
        kem.encapsulate(public_key[:-1])
    with pytest.raises(KemError):
        kem.decapsulate(b"not-a-secret-key", kem.encapsulate(public_key)[1])
    shared_key, encapsulation = kem.encapsulate(public_key)
    assert len(shared_key) == 32
    with pytest.raises(KemError):
        kem.decapsulate(secret_key, encapsulation[:-1])
    with pytest.raises(KemError):
        kem.decapsulate(secret_key, b"x")


def test_both_kem_halves_contribute_to_derived_key() -> None:
    encapsulation = b"encapsulation-transcript"
    base = kem.derive_key(b"\x01" * 32, b"\x02" * 32, encapsulation)
    assert len(base) == 32
    assert base != kem.derive_key(b"\x03" * 32, b"\x02" * 32, encapsulation)
    assert base != kem.derive_key(b"\x01" * 32, b"\x04" * 32, encapsulation)
    assert base != kem.derive_key(b"\x01" * 32, b"\x02" * 32, b"other-transcript")
