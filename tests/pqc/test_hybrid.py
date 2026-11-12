"""Hybrid suite construction, downgrade rejection and instrumented both-checks tests."""

from __future__ import annotations

import pytest

from delegbench.pqc.domain import DEFAULT_DOMAIN_TAG, build_signed_message
from delegbench.pqc.encoding import decode_components, encode_components
from delegbench.pqc.primitives import PrimitiveSizes
from delegbench.pqc.registry import get_suite
from delegbench.pqc.suites import HybridSuite


class InstrumentedPrimitive:
    def __init__(
        self,
        name: str,
        *,
        result: bool = True,
        raises: bool = False,
        key_byte: bytes = b"P",
        sig_byte: bytes = b"S",
    ) -> None:
        self.name = name
        self.supports_context = True
        self.sizes = PrimitiveSizes(pk_bytes=4, sk_bytes=4, sig_bytes=4)
        self.result = result
        self.raises = raises
        self.key_byte = key_byte
        self.sig_byte = sig_byte
        self.sign_calls: list[tuple[bytes, bytes, bytes]] = []
        self.verify_calls: list[tuple[bytes, bytes, bytes, bytes]] = []

    def keygen(self) -> tuple[bytes, bytes]:
        return self.key_byte * 4, self.key_byte * 4

    def sign(self, sk: bytes, message: bytes, context: bytes) -> bytes:
        self.sign_calls.append((sk, message, context))
        return self.sig_byte * 4

    def verify(self, pk: bytes, message: bytes, signature: bytes, context: bytes) -> bool:
        self.verify_calls.append((pk, message, signature, context))
        if self.raises:
            raise RuntimeError("instrumented failure")
        return self.result


def _stub_inputs(
    first: InstrumentedPrimitive, second: InstrumentedPrimitive
) -> tuple[bytes, bytes]:
    public_key = encode_components(
        b"A" * first.sizes.pk_bytes,
        b"B" * second.sizes.pk_bytes,
    )
    signature = encode_components(
        b"1" * first.sizes.sig_bytes,
        b"2" * second.sizes.sig_bytes,
    )
    return public_key, signature


def test_hybrid_verify_runs_both_checks_when_first_fails() -> None:
    first = InstrumentedPrimitive("first", result=False)
    second = InstrumentedPrimitive("second", result=True)
    suite = HybridSuite("test-hybrid", [first, second])
    pk, sig = _stub_inputs(first, second)
    assert suite.verify(pk, b"payload", sig, DEFAULT_DOMAIN_TAG) is False
    assert [call is not None for call in first.verify_calls] == [True]
    assert [call is not None for call in second.verify_calls] == [True]
    assert len(first.verify_calls) == 1
    assert len(second.verify_calls) == 1


def test_hybrid_verify_runs_second_check_when_first_raises() -> None:
    first = InstrumentedPrimitive("first", raises=True)
    second = InstrumentedPrimitive("second", result=True)
    suite = HybridSuite("test-hybrid", [first, second])
    pk, sig = _stub_inputs(first, second)
    assert suite.verify(pk, b"payload", sig, DEFAULT_DOMAIN_TAG) is False
    assert len(first.verify_calls) == 1
    assert len(second.verify_calls) == 1


def test_hybrid_verify_fails_when_only_second_fails_but_runs_first() -> None:
    first = InstrumentedPrimitive("first", result=True)
    second = InstrumentedPrimitive("second", result=False)
    suite = HybridSuite("test-hybrid", [first, second])
    pk, sig = _stub_inputs(first, second)
    assert suite.verify(pk, b"payload", sig, DEFAULT_DOMAIN_TAG) is False
    assert len(first.verify_calls) == 1
    assert len(second.verify_calls) == 1


def test_hybrid_verify_succeeds_only_when_both_succeed() -> None:
    first = InstrumentedPrimitive("first", result=True)
    second = InstrumentedPrimitive("second", result=True)
    suite = HybridSuite("test-hybrid", [first, second])
    pk, sig = _stub_inputs(first, second)
    assert suite.verify(pk, b"payload", sig, DEFAULT_DOMAIN_TAG) is True
    assert len(first.verify_calls) == 1
    assert len(second.verify_calls) == 1


def test_hybrid_sign_feeds_identical_message_and_context_to_both_components() -> None:
    first = InstrumentedPrimitive("first", key_byte=b"E", sig_byte=b"e")
    second = InstrumentedPrimitive("second", key_byte=b"Q", sig_byte=b"q")
    suite = HybridSuite("test-hybrid", [first, second])
    pk, sk = suite.keygen()
    assert pk == encode_components(b"E" * 4, b"Q" * 4)
    assert sk == encode_components(b"E" * 4, b"Q" * 4)
    sig = suite.sign(sk, b"payload", DEFAULT_DOMAIN_TAG)
    assert sig == encode_components(b"e" * 4, b"q" * 4)
    expected_message = build_signed_message("test-hybrid", b"payload", DEFAULT_DOMAIN_TAG)
    assert len(first.sign_calls) == 1
    assert len(second.sign_calls) == 1
    assert first.sign_calls[0][1] == expected_message
    assert second.sign_calls[0][1] == expected_message
    assert first.sign_calls[0][2] == DEFAULT_DOMAIN_TAG
    assert second.sign_calls[0][2] == DEFAULT_DOMAIN_TAG


def test_encoding_round_trip_and_malformed_inputs() -> None:
    parts = [b"a", b"", b"ccc"]
    blob = encode_components(*parts)
    assert decode_components(blob, 3) == parts
    assert decode_components(blob, 2) is None
    assert decode_components(blob[:-1], 3) is None
    assert decode_components(blob + b"x", 3) is None
    assert decode_components(b"\x00\x00\x00\x05ab", 1) is None


def _real_hybrid() -> tuple[HybridSuite, bytes, bytes, bytes, list[bytes]]:
    suite = get_suite("hybrid-ed25519-mldsa65")
    assert isinstance(suite, HybridSuite)
    pk, sk = suite.keygen()
    payload = b"hybrid payload"
    sig = suite.sign(sk, payload, DEFAULT_DOMAIN_TAG)
    assert suite.verify(pk, payload, sig, DEFAULT_DOMAIN_TAG) is True
    parts = decode_components(sig, 2)
    assert parts is not None
    return suite, pk, payload, sig, parts


def test_hybrid_component_sizes_are_ed25519_then_mldsa65() -> None:
    suite, pk, _, sig, sig_parts = _real_hybrid()
    pk_parts = decode_components(pk, 2)
    assert pk_parts is not None
    assert (len(pk_parts[0]), len(pk_parts[1])) == (32, 1952)
    assert (len(sig_parts[0]), len(sig_parts[1])) == (64, 3309)
    assert len(sig) == suite.sizes().sig_bytes
    assert pk == encode_components(pk_parts[0], pk_parts[1])


def test_downgrade_raw_halves_and_partial_blobs_fail() -> None:
    suite, pk, payload, _, sig_parts = _real_hybrid()
    ed_sig, pq_sig = sig_parts
    partials = [
        ed_sig,
        pq_sig,
        encode_components(ed_sig),
        encode_components(pq_sig),
        encode_components(ed_sig, b""),
        encode_components(b"", pq_sig),
        encode_components(ed_sig, pq_sig, b""),
        encode_components(pq_sig, ed_sig),
        encode_components(ed_sig, pq_sig) + b"\x00",
    ]
    for candidate in partials:
        assert suite.verify(pk, payload, candidate, DEFAULT_DOMAIN_TAG) is False


def test_tampering_each_hybrid_component_fails() -> None:
    suite, pk, payload, _, sig_parts = _real_hybrid()
    for index in (0, 1):
        tampered = [sig_parts[0], sig_parts[1]]
        component = bytearray(tampered[index])
        component[len(component) // 2] ^= 0x01
        tampered[index] = bytes(component)
        assert suite.verify(pk, payload, encode_components(*tampered), DEFAULT_DOMAIN_TAG) is False


def test_hybrid_rejects_malformed_public_key() -> None:
    suite, pk, payload, sig, _ = _real_hybrid()
    assert suite.verify(b"", payload, sig, DEFAULT_DOMAIN_TAG) is False
    assert (
        suite.verify(encode_components(b"x" * 32, b"y" * 1952), payload, sig, DEFAULT_DOMAIN_TAG)
        is False
    )
    assert suite.verify(pk + b"\x00", payload, sig, DEFAULT_DOMAIN_TAG) is False
    assert suite.verify(pk, payload, sig, DEFAULT_DOMAIN_TAG) is True


def test_downgrade_ed25519_signature_under_hybrid_suite_id_fails() -> None:
    ed = get_suite("ed25519")
    hybrid = get_suite("hybrid-ed25519-mldsa65")
    ed_pk, ed_sk = ed.keygen()
    hybrid_pk, _ = hybrid.keygen()
    sig = ed.sign(ed_sk, b"payload", DEFAULT_DOMAIN_TAG)
    assert (
        hybrid.verify(hybrid_pk, b"payload", encode_components(sig, b""), DEFAULT_DOMAIN_TAG)
        is False
    )
    assert (
        hybrid.verify(hybrid_pk, b"payload", encode_components(b"", sig), DEFAULT_DOMAIN_TAG)
        is False
    )
    assert len(ed_pk) == 32


@pytest.mark.parametrize("suite_id", ["mldsa44", "mldsa65", "mldsa87", "slhdsa-sha2-128s"])
def test_single_suites_reject_hybrid_wrapped_signature(suite_id: str) -> None:
    suite = get_suite(suite_id)
    pk, sk = suite.keygen()
    sig = suite.sign(sk, b"payload", DEFAULT_DOMAIN_TAG)
    wrapped = encode_components(sig, b"")
    assert suite.verify(pk, b"payload", wrapped, DEFAULT_DOMAIN_TAG) is False
