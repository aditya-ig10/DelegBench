"""liboqs backend: mechanism introspection and ML-DSA/ML-KEM/SLH-DSA wrappers."""

from __future__ import annotations

import importlib
import importlib.metadata
import os
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Final, Literal

from delegbench.pqc.errors import BackendUnavailableError
from delegbench.pqc.primitives import PrimitiveSizes

BackendName = Literal["liboqs", "noble"]

REQUIRED_SIG_MECHANISMS: Final[dict[str, str]] = {
    "mldsa44": "ML-DSA-44",
    "mldsa65": "ML-DSA-65",
    "mldsa87": "ML-DSA-87",
    "slhdsa-sha2-128s": "SLH_DSA_PURE_SHA2_128S",
}
REQUIRED_KEM_MECHANISMS: Final[dict[str, str]] = {
    "mlkem768": "ML-KEM-768",
}
LEGACY_TOKENS: Final[tuple[str, ...]] = (
    "Dilithium",
    "Kyber",
    "SPHINCS",
    "Falcon",
    "sphincs",
    "dilithium",
    "kyber",
)

_oqs_module: Any = None


def _oqs() -> Any:
    """Import ``oqs`` lazily; liboqs-python builds liboqs on first import if needed."""
    global _oqs_module
    if _oqs_module is None:
        try:
            _oqs_module = importlib.import_module("oqs")
        except (Exception, SystemExit) as exc:  # pragma: no cover - depends on host toolchain
            raise BackendUnavailableError(
                f"liboqs-python is not importable: {type(exc).__name__}: {exc}"
            ) from exc
    return _oqs_module


def resolve_backend_name(env: Mapping[str, str] | None = None) -> BackendName:
    """Resolve ``DELEGBENCH_PQC_BACKEND`` to a concrete backend.

    ``auto`` selects liboqs when it can be imported and exposes the required
    FIPS-standard mechanisms. The noble sidecar is only a fallback and is not
    needed when liboqs is available.
    """
    source = os.environ if env is None else env
    raw = source.get("DELEGBENCH_PQC_BACKEND", "auto")
    name = raw.strip().lower() or "auto"
    if name == "auto":
        try:
            enabled_sig, enabled_kem = enabled_mechanisms()
            resolve_mechanisms(enabled_sig, enabled_kem)
        except BackendUnavailableError as exc:
            raise BackendUnavailableError(
                f"liboqs backend unavailable and no noble sidecar is installed: {exc}"
            ) from exc
        return "liboqs"
    if name == "liboqs":
        return "liboqs"
    if name == "noble":
        raise BackendUnavailableError(
            "DELEGBENCH_PQC_BACKEND=noble requested, but the noble sidecar is not "
            "installed because liboqs 0.17.0 with FIPS-standard mechanisms is available"
        )
    raise BackendUnavailableError(
        f"unknown DELEGBENCH_PQC_BACKEND={raw!r}; expected liboqs, noble or auto"
    )


def enabled_mechanisms() -> tuple[tuple[str, ...], tuple[str, ...]]:
    oqs = _oqs()
    try:
        sigs = tuple(sorted(str(name) for name in oqs.get_enabled_sig_mechanisms()))
        kems = tuple(sorted(str(name) for name in oqs.get_enabled_kem_mechanisms()))
    except Exception as exc:  # pragma: no cover - host library failure
        raise BackendUnavailableError(f"failed to introspect liboqs mechanisms: {exc}") from exc
    return sigs, kems


@dataclass(frozen=True)
class ResolvedMechanisms:
    backend: str
    liboqs_version: str
    liboqs_python_version: str
    sig: dict[str, str]
    kem: dict[str, str]
    enabled_sig: tuple[str, ...]
    enabled_kem: tuple[str, ...]


def resolve_mechanisms(
    enabled_sig: Iterable[str],
    enabled_kem: Iterable[str],
    *,
    liboqs_version: str = "unknown",
    liboqs_python_version: str = "unknown",
) -> ResolvedMechanisms:
    """Map registry keys to exact liboqs mechanism names.

    Fails loudly when FIPS-standard names are absent. Legacy pre-standard names
    (Dilithium, Kyber, ...) are never substituted silently.
    """
    sig_set = set(enabled_sig)
    kem_set = set(enabled_kem)
    missing: list[str] = []
    sig_map: dict[str, str] = {}
    for key, required in REQUIRED_SIG_MECHANISMS.items():
        if required in sig_set:
            sig_map[key] = required
        else:
            missing.append(required)
    kem_map: dict[str, str] = {}
    for key, required in REQUIRED_KEM_MECHANISMS.items():
        if required in kem_set:
            kem_map[key] = required
        else:
            missing.append(required)
    if missing:
        legacy_found = sorted(
            name for name in sig_set | kem_set if any(token in name for token in LEGACY_TOKENS)
        )
        detail = f"missing required FIPS-standard liboqs mechanisms: {', '.join(missing)}"
        if legacy_found:
            detail += (
                f"; only legacy/alternative mechanism names found: {', '.join(legacy_found)}. "
                "Refusing to substitute pre-standard algorithms."
            )
        raise BackendUnavailableError(detail)
    return ResolvedMechanisms(
        backend="liboqs",
        liboqs_version=liboqs_version,
        liboqs_python_version=liboqs_python_version,
        sig=sig_map,
        kem=kem_map,
        enabled_sig=tuple(sorted(sig_set)),
        enabled_kem=tuple(sorted(kem_set)),
    )


def oqs_versions() -> tuple[str, str]:
    """Return ``(liboqs-python version, native liboqs version)``."""
    oqs = _oqs()
    try:
        python_version = importlib.metadata.version("liboqs-python")
    except importlib.metadata.PackageNotFoundError:
        python_version = "unknown"
    try:
        native_version = str(oqs.oqs_version())
    except Exception:  # pragma: no cover - host library failure
        native_version = "unknown"
    return python_version, native_version


@lru_cache(maxsize=4)
def _resolved_for_backend(backend: str) -> ResolvedMechanisms:
    if backend != "liboqs":
        raise BackendUnavailableError(f"backend {backend!r} is not installed")
    sigs, kems = enabled_mechanisms()
    python_version, native_version = oqs_versions()
    return resolve_mechanisms(
        sigs,
        kems,
        liboqs_version=native_version,
        liboqs_python_version=python_version,
    )


def default_mechanisms() -> ResolvedMechanisms:
    """Introspect the active backend once and return resolved mechanism names."""
    backend = resolve_backend_name()
    return _resolved_for_backend(backend)


def clear_backend_cache() -> None:
    """Clear cached backend introspection (used by tests)."""
    _resolved_for_backend.cache_clear()
    mlkem768_primitive.cache_clear()


class LiboqsSignaturePrimitive:
    """ML-DSA / SLH-DSA via ``liboqs-python``; no primitives are hand-rolled."""

    def __init__(self, mechanism: str) -> None:
        oqs = _oqs()
        self.name = mechanism
        with oqs.Signature(mechanism) as signer:
            self.alg_version = str(signer.alg_version)
            self.claimed_nist_level = int(signer.claimed_nist_level)
            self.supports_context = bool(signer.sig_with_ctx_support)
            self.sizes = PrimitiveSizes(
                pk_bytes=int(signer.length_public_key),
                sk_bytes=int(signer.length_secret_key),
                sig_bytes=int(signer.length_signature),
            )

    def keygen(self) -> tuple[bytes, bytes]:
        oqs = _oqs()
        with oqs.Signature(self.name) as signer:
            public_key = bytes(signer.generate_keypair())
            secret_key = bytes(signer.export_secret_key())
        return public_key, secret_key

    def sign(self, sk: bytes, message: bytes, context: bytes) -> bytes:
        if len(sk) != self.sizes.sk_bytes:
            raise ValueError(
                f"{self.name} secret key must be {self.sizes.sk_bytes} bytes, got {len(sk)}"
            )
        oqs = _oqs()
        with oqs.Signature(self.name, secret_key=sk) as signer:
            if self.supports_context:
                return bytes(signer.sign_with_ctx_str(message, context))
            return bytes(signer.sign(message))

    def verify(self, pk: bytes, message: bytes, signature: bytes, context: bytes) -> bool:
        if len(pk) != self.sizes.pk_bytes or len(signature) != self.sizes.sig_bytes:
            return False
        oqs = _oqs()
        try:
            with oqs.Signature(self.name) as verifier:
                if self.supports_context:
                    return bool(verifier.verify_with_ctx_str(message, signature, context, pk))
                return bool(verifier.verify(message, signature, pk))
        except Exception:
            return False


class LiboqsKemPrimitive:
    """ML-KEM via ``liboqs-python``."""

    def __init__(self, mechanism: str) -> None:
        oqs = _oqs()
        self.name = mechanism
        with oqs.KeyEncapsulation(mechanism) as kem:
            self.alg_version = str(kem.alg_version)
            self.claimed_nist_level = int(kem.claimed_nist_level)
            self.pk_bytes = int(kem.length_public_key)
            self.sk_bytes = int(kem.length_secret_key)
            self.ciphertext_bytes = int(kem.length_ciphertext)
            self.shared_secret_bytes = int(kem.length_shared_secret)

    def keygen(self) -> tuple[bytes, bytes]:
        oqs = _oqs()
        with oqs.KeyEncapsulation(self.name) as kem:
            public_key = bytes(kem.generate_keypair())
            secret_key = bytes(kem.export_secret_key())
        return public_key, secret_key

    def encapsulate(self, pk: bytes) -> tuple[bytes, bytes]:
        """Return ``(shared_secret, ciphertext)``."""
        if len(pk) != self.pk_bytes:
            raise ValueError(f"{self.name} public key must be {self.pk_bytes} bytes")
        oqs = _oqs()
        with oqs.KeyEncapsulation(self.name) as kem:
            ciphertext, shared_secret = kem.encap_secret(pk)
        return bytes(shared_secret), bytes(ciphertext)

    def decapsulate(self, sk: bytes, ciphertext: bytes) -> bytes:
        if len(sk) != self.sk_bytes:
            raise ValueError(f"{self.name} secret key must be {self.sk_bytes} bytes")
        if len(ciphertext) != self.ciphertext_bytes:
            raise ValueError(f"{self.name} ciphertext must be {self.ciphertext_bytes} bytes")
        oqs = _oqs()
        with oqs.KeyEncapsulation(self.name, secret_key=sk) as kem:
            shared_secret = kem.decap_secret(ciphertext)
        return bytes(shared_secret)


@lru_cache(maxsize=1)
def mlkem768_primitive() -> LiboqsKemPrimitive:
    """Return the cached ML-KEM-768 wrapper for the resolved backend."""
    resolved = default_mechanisms()
    return LiboqsKemPrimitive(resolved.kem["mlkem768"])
