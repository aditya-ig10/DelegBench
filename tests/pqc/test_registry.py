"""Suite registry, metadata and exact FIPS size assertions."""

from __future__ import annotations

import pytest

from delegbench.pqc.domain import (
    DEFAULT_DOMAIN_TAG,
    DOMAIN_TAG_DELEGATION_LINK,
    DOMAIN_TAG_INVOCATION_PROOF,
    build_signed_message,
    normalize_domain_tag,
)
from delegbench.pqc.errors import UnknownSuiteError
from delegbench.pqc.registry import SUITE_IDS, get_suite, suite_info, suite_infos

EXPECTED_SIZES = {
    "ed25519": (32, 32, 64),
    "mldsa44": (1312, 2560, 2420),
    "mldsa65": (1952, 4032, 3309),
    "mldsa87": (2592, 4896, 4627),
    "hybrid-ed25519-mldsa65": (1992, 4072, 3381),
    "slhdsa-sha2-128s": (32, 64, 7856),
}


def test_registry_contains_all_named_suites() -> None:
    assert SUITE_IDS == (
        "ed25519",
        "mldsa44",
        "mldsa65",
        "mldsa87",
        "hybrid-ed25519-mldsa65",
        "slhdsa-sha2-128s",
    )
    infos = suite_infos()
    assert [info.suite_id for info in infos] == list(SUITE_IDS)
    assert all(info.available for info in infos)
    names = {info.suite_id for info in infos}
    assert names == set(EXPECTED_SIZES)


def test_fips_and_classical_sizes_are_exact() -> None:
    assert get_suite("ed25519").sizes().model_dump() == {
        "pk_bytes": 32,
        "sk_bytes": 32,
        "sig_bytes": 64,
    }
    assert get_suite("mldsa44").sizes().pk_bytes == 1312
    assert get_suite("mldsa44").sizes().sig_bytes == 2420
    assert get_suite("mldsa65").sizes().pk_bytes == 1952
    assert get_suite("mldsa65").sizes().sig_bytes == 3309
    assert get_suite("mldsa87").sizes().pk_bytes == 2592
    assert get_suite("mldsa87").sizes().sig_bytes == 4627
    for suite_id, (pk_bytes, sk_bytes, sig_bytes) in EXPECTED_SIZES.items():
        sizes = get_suite(suite_id).sizes()
        assert (sizes.pk_bytes, sizes.sk_bytes, sizes.sig_bytes) == (
            pk_bytes,
            sk_bytes,
            sig_bytes,
        ), suite_id


def test_reported_sizes_match_actual_keygen_and_sign() -> None:
    for suite_id in SUITE_IDS:
        suite = get_suite(suite_id)
        pk, sk = suite.keygen()
        sig = suite.sign(sk, b"size-check", DEFAULT_DOMAIN_TAG)
        sizes = suite.sizes()
        assert len(pk) == sizes.pk_bytes, suite_id
        assert len(sk) == sizes.sk_bytes, suite_id
        assert len(sig) == sizes.sig_bytes, suite_id


def test_suite_metadata_flags() -> None:
    ed = suite_info("ed25519")
    assert ed.classical and not ed.pq and not ed.hybrid
    assert ed.standard == ["RFC 8032"]

    mldsa65 = suite_info("mldsa65")
    assert not mldsa65.classical and mldsa65.pq and not mldsa65.hybrid
    assert mldsa65.standard == ["FIPS 204"]

    hybrid = suite_info("hybrid-ed25519-mldsa65")
    assert hybrid.classical and hybrid.pq and hybrid.hybrid
    assert hybrid.components == ["Ed25519", "ML-DSA-65"]
    assert set(hybrid.standard) == {"RFC 8032", "FIPS 204"}

    slh = suite_info("slhdsa-sha2-128s")
    assert not slh.classical and slh.pq and not slh.hybrid
    assert slh.standard == ["FIPS 205"]


def test_unknown_suite_fails_loudly() -> None:
    with pytest.raises(UnknownSuiteError, match="unknown suite"):
        get_suite("dilithium3")


def test_domain_tags_and_signed_message_construction() -> None:
    assert DEFAULT_DOMAIN_TAG == DOMAIN_TAG_DELEGATION_LINK == b"DELEGBENCH/v1/delegation-link"
    assert DOMAIN_TAG_INVOCATION_PROOF == b"DELEGBENCH/v1/invocation-proof"
    full = build_signed_message("mldsa65", b"payload")
    assert full == b"DELEGBENCH/v1/delegation-link" + b"mldsa65" + b"payload"
    other_suite = build_signed_message("mldsa44", b"payload")
    assert full != other_suite
    other_tag = build_signed_message(
        "mldsa65",
        b"payload",
        DOMAIN_TAG_INVOCATION_PROOF,
    )
    assert full != other_tag
    assert normalize_domain_tag("DELEGBENCH/v1/x") == b"DELEGBENCH/v1/x"
    with pytest.raises(ValueError):
        normalize_domain_tag(b"")
    with pytest.raises(ValueError):
        normalize_domain_tag(b"x" * 256)
