"""Backend selection and loud failure on missing/legacy liboqs mechanism names."""

from __future__ import annotations

import pytest

from delegbench.pqc.errors import BackendUnavailableError
from delegbench.pqc.liboqs_backend import (
    REQUIRED_KEM_MECHANISMS,
    REQUIRED_SIG_MECHANISMS,
    default_mechanisms,
    resolve_backend_name,
    resolve_mechanisms,
)


def _standard_names() -> tuple[list[str], list[str]]:
    return list(REQUIRED_SIG_MECHANISMS.values()), list(REQUIRED_KEM_MECHANISMS.values())


def test_resolve_backend_name_auto_and_explicit_liboqs() -> None:
    assert resolve_backend_name({"DELEGBENCH_PQC_BACKEND": "liboqs"}) == "liboqs"
    assert resolve_backend_name({}) == "liboqs"
    assert resolve_backend_name({"DELEGBENCH_PQC_BACKEND": "auto"}) == "liboqs"


def test_resolve_backend_name_noble_and_unknown_fail_loudly() -> None:
    with pytest.raises(BackendUnavailableError, match="noble"):
        resolve_backend_name({"DELEGBENCH_PQC_BACKEND": "noble"})
    with pytest.raises(BackendUnavailableError, match="unknown"):
        resolve_backend_name({"DELEGBENCH_PQC_BACKEND": "something-else"})


def test_resolve_mechanisms_maps_exact_fips_names() -> None:
    sigs, kems = _standard_names()
    resolved = resolve_mechanisms([*sigs, "ML-DSA-44-extmu"], kems)
    assert resolved.backend == "liboqs"
    assert resolved.sig == {
        "mldsa44": "ML-DSA-44",
        "mldsa65": "ML-DSA-65",
        "mldsa87": "ML-DSA-87",
        "slhdsa-sha2-128s": "SLH_DSA_PURE_SHA2_128S",
    }
    assert resolved.kem == {"mlkem768": "ML-KEM-768"}


def test_resolve_mechanisms_fails_loudly_on_legacy_only_names() -> None:
    legacy_sigs = ["Dilithium2", "Dilithium3", "Dilithium5", "SPHINCS+-SHA2-128s-simple"]
    legacy_kems = ["Kyber512", "Kyber768", "Kyber1024"]
    with pytest.raises(BackendUnavailableError) as excinfo:
        resolve_mechanisms(legacy_sigs, legacy_kems)
    message = str(excinfo.value)
    assert "missing required FIPS-standard liboqs mechanisms" in message
    assert "legacy/alternative mechanism names found" in message
    assert "Dilithium3" in message
    assert "Kyber768" in message
    assert "Refusing to substitute" in message


def test_resolve_mechanisms_fails_if_any_standard_name_missing() -> None:
    sigs, kems = _standard_names()
    missing = [name for name in sigs if name != "ML-DSA-87"]
    with pytest.raises(BackendUnavailableError, match="ML-DSA-87"):
        resolve_mechanisms(missing, kems)
    with pytest.raises(BackendUnavailableError, match="ML-KEM-768"):
        resolve_mechanisms(sigs, [])


def test_resolve_mechanisms_empty_environment_fails() -> None:
    with pytest.raises(BackendUnavailableError, match="FIPS-standard"):
        resolve_mechanisms([], [])


def test_default_mechanisms_reports_real_liboqs_version_and_names() -> None:
    resolved = default_mechanisms()
    assert resolved.backend == "liboqs"
    assert resolved.liboqs_version
    assert resolved.liboqs_python_version
    assert "ML-DSA-65" in resolved.enabled_sig
    assert "ML-KEM-768" in resolved.enabled_kem
    assert resolved.kem["mlkem768"] == "ML-KEM-768"
