"""Sign/verify round trips, tamper tests, domain separation and known-answer checks."""

from __future__ import annotations

import pytest

from delegbench.pqc.domain import (
    DEFAULT_DOMAIN_TAG,
    DOMAIN_TAG_INVOCATION_PROOF,
    build_signed_message,
)
from delegbench.pqc.primitives import Ed25519Primitive
from delegbench.pqc.registry import SUITE_IDS, get_suite
from delegbench.pqc.suites import SingleSuite

ALL_SUITES = list(SUITE_IDS)


@pytest.mark.parametrize("suite_id", ALL_SUITES)
def test_round_trip_sign_verify(suite_id: str) -> None:
    suite = get_suite(suite_id)
    pk, sk = suite.keygen()
    message = b"delegation-link-payload"
    sig = suite.sign(sk, message, DEFAULT_DOMAIN_TAG)
    assert suite.verify(pk, message, sig, DEFAULT_DOMAIN_TAG) is True


@pytest.mark.parametrize("suite_id", ALL_SUITES)
def test_tampered_message_fails(suite_id: str) -> None:
    suite = get_suite(suite_id)
    pk, sk = suite.keygen()
    sig = suite.sign(sk, b"original", DEFAULT_DOMAIN_TAG)
    assert suite.verify(pk, b"original!", sig, DEFAULT_DOMAIN_TAG) is False
    assert suite.verify(pk, b"Original", sig, DEFAULT_DOMAIN_TAG) is False
    assert suite.verify(pk, b"", sig, DEFAULT_DOMAIN_TAG) is False


@pytest.mark.parametrize("suite_id", ALL_SUITES)
def test_tampered_signature_fails(suite_id: str) -> None:
    suite = get_suite(suite_id)
    pk, sk = suite.keygen()
    message = b"payload"
    sig = suite.sign(sk, message, DEFAULT_DOMAIN_TAG)
    tampered = bytearray(sig)
    tampered[len(tampered) // 2] ^= 0x01
    assert suite.verify(pk, message, bytes(tampered), DEFAULT_DOMAIN_TAG) is False


@pytest.mark.parametrize("suite_id", ALL_SUITES)
def test_wrong_key_fails(suite_id: str) -> None:
    suite = get_suite(suite_id)
    _pk, sk = suite.keygen()
    other_pk, _ = suite.keygen()
    sig = suite.sign(sk, b"payload", DEFAULT_DOMAIN_TAG)
    assert suite.verify(other_pk, b"payload", sig, DEFAULT_DOMAIN_TAG) is False


@pytest.mark.parametrize("suite_id", ALL_SUITES)
def test_truncated_and_extended_signature_fail(suite_id: str) -> None:
    suite = get_suite(suite_id)
    pk, sk = suite.keygen()
    message = b"payload"
    sig = suite.sign(sk, message, DEFAULT_DOMAIN_TAG)
    for bad in (b"", sig[:1], sig[: len(sig) // 2], sig[:-1], sig + b"\x00"):
        assert suite.verify(pk, message, bad, DEFAULT_DOMAIN_TAG) is False


@pytest.mark.parametrize("suite_id", ALL_SUITES)
def test_malformed_public_key_fails(suite_id: str) -> None:
    suite = get_suite(suite_id)
    pk, sk = suite.keygen()
    sig = suite.sign(sk, b"payload", DEFAULT_DOMAIN_TAG)
    for bad_pk in (b"", pk[:-1], pk + b"\x00", b"0" * len(pk)):
        assert suite.verify(bad_pk, b"payload", sig, DEFAULT_DOMAIN_TAG) is False


@pytest.mark.parametrize("suite_id", ALL_SUITES)
def test_wrong_domain_tag_fails(suite_id: str) -> None:
    suite = get_suite(suite_id)
    pk, sk = suite.keygen()
    message = b"payload"
    sig = suite.sign(sk, message, DOMAIN_TAG_INVOCATION_PROOF)
    assert suite.verify(pk, message, sig, DOMAIN_TAG_INVOCATION_PROOF) is True
    assert suite.verify(pk, message, sig, DEFAULT_DOMAIN_TAG) is False


def test_suite_id_is_bound_into_the_signed_message() -> None:
    suite = get_suite("mldsa65")
    assert isinstance(suite, SingleSuite)
    pk, sk = suite.keygen()
    payload = b"payload"
    signed = build_signed_message(suite.name, payload, DEFAULT_DOMAIN_TAG)
    assert signed == DEFAULT_DOMAIN_TAG + b"mldsa65" + payload
    raw_sig = suite.sign(sk, payload, DEFAULT_DOMAIN_TAG)
    assert suite.verify(pk, payload, raw_sig, DEFAULT_DOMAIN_TAG) is True
    assert suite.primitive.verify(pk, signed, raw_sig, DEFAULT_DOMAIN_TAG) is True
    assert suite.primitive.verify(pk, payload, raw_sig, DEFAULT_DOMAIN_TAG) is False
    wrong_suite_sig = suite.primitive.sign(
        sk,
        build_signed_message("mldsa44", payload, DEFAULT_DOMAIN_TAG),
        DEFAULT_DOMAIN_TAG,
    )
    assert suite.verify(pk, payload, wrong_suite_sig, DEFAULT_DOMAIN_TAG) is False


def test_cross_suite_confusion_fails() -> None:
    mldsa65 = get_suite("mldsa65")
    hybrid = get_suite("hybrid-ed25519-mldsa65")
    _mldsa_pk, mldsa_sk = mldsa65.keygen()
    hybrid_pk, _ = hybrid.keygen()
    sig = mldsa65.sign(mldsa_sk, b"payload", DEFAULT_DOMAIN_TAG)
    assert hybrid.verify(hybrid_pk, b"payload", sig, DEFAULT_DOMAIN_TAG) is False

    ed = get_suite("ed25519")
    _ed_pk, ed_sk = ed.keygen()
    ed_sig = ed.sign(ed_sk, b"payload", DEFAULT_DOMAIN_TAG)
    assert hybrid.verify(hybrid_pk, b"payload", ed_sig, DEFAULT_DOMAIN_TAG) is False

    # Even wrapping a valid single-suite signature into the hybrid encoding fails.
    from delegbench.pqc.encoding import encode_components

    assert (
        hybrid.verify(
            hybrid_pk,
            b"payload",
            encode_components(ed_sig, ed_sig),
            DEFAULT_DOMAIN_TAG,
        )
        is False
    )


def test_ed25519_rfc8032_known_answer_vector() -> None:
    secret_key = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    public_key = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    signature = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    primitive = Ed25519Primitive()
    assert primitive.keygen()[0] != public_key  # keygen is random
    assert primitive.sign(secret_key, b"", b"ctx") == signature
    assert primitive.verify(public_key, b"", signature, b"ctx") is True
    assert primitive.verify(public_key, b"x", signature, b"ctx") is False


@pytest.mark.parametrize(
    ("suite_id", "mechanism"),
    [
        ("mldsa44", "ML-DSA-44"),
        ("mldsa65", "ML-DSA-65"),
        ("mldsa87", "ML-DSA-87"),
        ("slhdsa-sha2-128s", "SLH_DSA_PURE_SHA2_128S"),
    ],
)
def test_liboqs_wrapper_cross_checks_direct_library(suite_id: str, mechanism: str) -> None:
    oqs = pytest.importorskip("oqs")
    suite = get_suite(suite_id)
    pk, sk = suite.keygen()
    payload = b"cross-check"
    sig = suite.sign(sk, payload, DEFAULT_DOMAIN_TAG)
    full_message = build_signed_message(suite_id, payload, DEFAULT_DOMAIN_TAG)
    with oqs.Signature(mechanism) as verifier:
        assert verifier.verify_with_ctx_str(full_message, sig, DEFAULT_DOMAIN_TAG, pk) is True
    with oqs.Signature(mechanism, secret_key=sk) as signer:
        direct_sig = bytes(signer.sign_with_ctx_str(full_message, DEFAULT_DOMAIN_TAG))
    assert suite.verify(pk, payload, direct_sig, DEFAULT_DOMAIN_TAG) is True
