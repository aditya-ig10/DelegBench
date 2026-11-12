"""DelegBench post-quantum cryptography core (N04)."""

from delegbench.pqc.domain import (
    DEFAULT_DOMAIN_TAG,
    DOMAIN_TAG_DELEGATION_LINK,
    DOMAIN_TAG_INVOCATION_PROOF,
    DOMAIN_TAG_REVOCATION,
    build_signed_message,
    normalize_domain_tag,
)
from delegbench.pqc.encoding import decode_components, encode_components
from delegbench.pqc.errors import (
    BackendUnavailableError,
    KemDecryptionError,
    KemError,
    PqcError,
    UnknownSuiteError,
)
from delegbench.pqc.kem import (
    KEM_COMPONENTS,
    SealedEnvelope,
    decapsulate,
    encapsulate,
    generate_keypair,
    kem_sizes,
    open,
    seal,
    seal_envelope,
)
from delegbench.pqc.registry import (
    SUITE_IDS,
    SuiteDefinition,
    get_definition,
    get_suite,
    list_suites,
    suite_info,
    suite_infos,
)
from delegbench.pqc.suites import HybridSuite, SingleSuite, Suite

__all__ = [
    "DEFAULT_DOMAIN_TAG",
    "DOMAIN_TAG_DELEGATION_LINK",
    "DOMAIN_TAG_INVOCATION_PROOF",
    "DOMAIN_TAG_REVOCATION",
    "KEM_COMPONENTS",
    "SUITE_IDS",
    "BackendUnavailableError",
    "HybridSuite",
    "KemDecryptionError",
    "KemError",
    "PqcError",
    "SealedEnvelope",
    "SingleSuite",
    "Suite",
    "SuiteDefinition",
    "UnknownSuiteError",
    "build_signed_message",
    "decapsulate",
    "decode_components",
    "encapsulate",
    "encode_components",
    "generate_keypair",
    "get_definition",
    "get_suite",
    "kem_sizes",
    "list_suites",
    "normalize_domain_tag",
    "open",
    "seal",
    "seal_envelope",
    "suite_info",
    "suite_infos",
]
