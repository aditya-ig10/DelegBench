"""Named PQC suite registry (crypto agility as data)."""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from typing import Final

from contracts.pqc import PqcSuiteInfo

from delegbench.pqc.errors import BackendUnavailableError, UnknownSuiteError
from delegbench.pqc.liboqs_backend import (
    LiboqsSignaturePrimitive,
    ResolvedMechanisms,
    default_mechanisms,
)
from delegbench.pqc.primitives import Ed25519Primitive, SignaturePrimitive
from delegbench.pqc.suites import HybridSuite, SingleSuite, Suite


@dataclass(frozen=True)
class SuiteDefinition:
    suite_id: str
    display_name: str
    components: tuple[str, ...]
    purpose: str
    classical: bool
    pq: bool
    hybrid: bool
    standard: tuple[str, ...]
    security_level: str | None
    notes: str | None
    primitive_keys: tuple[str, ...]


_DEFINITIONS: Final[tuple[SuiteDefinition, ...]] = (
    SuiteDefinition(
        suite_id="ed25519",
        display_name="Ed25519",
        components=("Ed25519",),
        purpose="Classical baseline",
        classical=True,
        pq=False,
        hybrid=False,
        standard=("RFC 8032",),
        security_level="128-bit classical",
        notes="Classical baseline only; not quantum-resistant.",
        primitive_keys=("ed25519",),
    ),
    SuiteDefinition(
        suite_id="mldsa44",
        display_name="ML-DSA-44",
        components=("ML-DSA-44",),
        purpose="Smallest post-quantum signature, per-hop delegation",
        classical=False,
        pq=True,
        hybrid=False,
        standard=("FIPS 204",),
        security_level="NIST level 2",
        notes=None,
        primitive_keys=("mldsa44",),
    ),
    SuiteDefinition(
        suite_id="mldsa65",
        display_name="ML-DSA-65",
        components=("ML-DSA-65",),
        purpose="Issuance and default post-quantum signature",
        classical=False,
        pq=True,
        hybrid=False,
        standard=("FIPS 204",),
        security_level="NIST level 3",
        notes=None,
        primitive_keys=("mldsa65",),
    ),
    SuiteDefinition(
        suite_id="mldsa87",
        display_name="ML-DSA-87",
        components=("ML-DSA-87",),
        purpose="High-assurance post-quantum signature",
        classical=False,
        pq=True,
        hybrid=False,
        standard=("FIPS 204",),
        security_level="NIST level 5",
        notes=None,
        primitive_keys=("mldsa87",),
    ),
    SuiteDefinition(
        suite_id="hybrid-ed25519-mldsa65",
        display_name="Hybrid Ed25519 + ML-DSA-65",
        components=("Ed25519", "ML-DSA-65"),
        purpose="Migration-safe default; both component signatures must verify",
        classical=True,
        pq=True,
        hybrid=True,
        standard=("RFC 8032", "FIPS 204"),
        security_level="128-bit classical + NIST level 3",
        notes="Signature blob is length-prefixed [ed_sig][pq_sig]; both checks always run.",
        primitive_keys=("ed25519", "mldsa65"),
    ),
    SuiteDefinition(
        suite_id="slhdsa-sha2-128s",
        display_name="SLH-DSA-SHA2-128s",
        components=("SLH-DSA-SHA2-128s",),
        purpose="Optional root/governance keys; slow and large, benchmark only",
        classical=False,
        pq=True,
        hybrid=False,
        standard=("FIPS 205",),
        security_level="NIST level 1",
        notes="Pure SLH-DSA-SHA2-128s (liboqs SLH_DSA_PURE_SHA2_128S); slow signing.",
        primitive_keys=("slhdsa-sha2-128s",),
    ),
)

_DEFINITION_BY_ID: dict[str, SuiteDefinition] = {d.suite_id: d for d in _DEFINITIONS}
SUITE_IDS: Final[tuple[str, ...]] = tuple(d.suite_id for d in _DEFINITIONS)


def _primitive_for(key: str, resolved: ResolvedMechanisms) -> SignaturePrimitive:
    if key == "ed25519":
        return Ed25519Primitive()
    mechanism = resolved.sig.get(key)
    if mechanism is None:
        raise BackendUnavailableError(
            f"no liboqs signature mechanism resolved for primitive key {key!r}"
        )
    return LiboqsSignaturePrimitive(mechanism)


@lru_cache(maxsize=4)
def _build_suite(suite_id: str, backend: str) -> Suite:
    del backend
    definition = _DEFINITION_BY_ID.get(suite_id)
    if definition is None:
        raise UnknownSuiteError(f"unknown suite {suite_id!r}; known suites: {', '.join(SUITE_IDS)}")
    resolved = default_mechanisms()
    primitives = tuple(_primitive_for(key, resolved) for key in definition.primitive_keys)
    if len(primitives) == 1:
        return SingleSuite(definition.suite_id, primitives[0])
    return HybridSuite(definition.suite_id, primitives)


def clear_suite_cache() -> None:
    """Clear the cached suite instances (used by tests)."""
    _build_suite.cache_clear()


def get_definition(suite_id: str) -> SuiteDefinition:
    definition = _DEFINITION_BY_ID.get(suite_id)
    if definition is None:
        raise UnknownSuiteError(f"unknown suite {suite_id!r}; known suites: {', '.join(SUITE_IDS)}")
    return definition


def get_suite(suite_id: str) -> Suite:
    """Return the named suite instance."""
    get_definition(suite_id)
    backend = default_mechanisms().backend
    return _build_suite(suite_id, backend)


def list_suites() -> list[Suite]:
    """Return all registered suites in canonical order."""
    return [get_suite(suite_id) for suite_id in SUITE_IDS]


def suite_info(suite_id: str) -> PqcSuiteInfo:
    definition = get_definition(suite_id)
    suite = get_suite(suite_id)
    sizes = suite.sizes()
    return PqcSuiteInfo(
        suite_id=definition.suite_id,
        name=definition.display_name,
        components=list(definition.components),
        purpose=definition.purpose,
        classical=definition.classical,
        pq=definition.pq,
        hybrid=definition.hybrid,
        standard=list(definition.standard),
        security_level=definition.security_level,
        notes=definition.notes,
        pk_bytes=sizes.pk_bytes,
        sk_bytes=sizes.sk_bytes,
        sig_bytes=sizes.sig_bytes,
        available=True,
    )


def suite_infos() -> list[PqcSuiteInfo]:
    """Return metadata and sizes for all registered suites."""
    return [suite_info(suite_id) for suite_id in SUITE_IDS]
