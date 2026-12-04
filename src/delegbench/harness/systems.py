"""Protocol registry and adapter factories used by the harness and API (N13)."""

from __future__ import annotations

from collections.abc import Callable

from contracts.api import ProtocolInfo
from contracts.enums import Capability

from delegbench.adapters.a1.adapter import A1Adapter
from delegbench.adapters.aip_reimpl.adapter import AipReimplAdapter
from delegbench.adapters.base import Adapter
from delegbench.adapters.biscuit.adapter import BiscuitAdapter
from delegbench.adapters.capweave.adapter import CapWeaveAdapter
from delegbench.adapters.macaroon.adapter import MacaroonAdapter
from delegbench.adapters.rfc8693.adapter import Rfc8693Adapter
from delegbench.adapters.vdap import VdapAdapter

SYSTEM_ORDER: tuple[str, ...] = (
    "vdap",
    "rfc8693",
    "macaroon",
    "biscuit",
    "capweave",
    "a1",
    "aip_reimpl",
)

_FACTORIES: dict[str, Callable[[], Adapter]] = {
    "vdap": VdapAdapter,
    "rfc8693": Rfc8693Adapter,
    "macaroon": MacaroonAdapter,
    "biscuit": BiscuitAdapter,
    "capweave": CapWeaveAdapter,
    "a1": A1Adapter,
    "aip_reimpl": AipReimplAdapter,
}

_DESCRIPTIONS: dict[str, str] = {
    "vdap": (
        "DelegBench reference protocol: hash-linked chain, per-link signatures, "
        "holder-bound invocation proofs, replay cache, revocation and PQC suites. "
        "Simulation only; keys live in memory."
    ),
    "rfc8693": (
        "RFC 8693-style OAuth 2.0 token exchange against an in-memory authorization "
        "server. Each hop requires a server round trip; no offline attenuation, "
        "chain binding, holder proof, replay cache or PQC."
    ),
    "macaroon": (
        "Macaroon delegation using pymacaroons caveats with local verification, "
        "offline attenuation and identifier revocation. No chain binding, holder "
        "proof, replay cache or PQC."
    ),
    "biscuit": (
        "Biscuit capability tokens (biscuit-python) with offline attenuation and "
        "Datalog checks, revocation identifiers and offline verification. No chain "
        "binding, holder proof, replay cache or PQC."
    ),
    "capweave": (
        "CapWeave attenuation-chain adapter using the capweave package with blind "
        "caveats, delegate key binding, replay protection and revocation. No PQC "
        "or aggregate-policy check."
    ),
    "a1": (
        "A1 identity-certificate delegation adapter. Reimplemented minimum faithful "
        "subset because upstream was not imported; declares only verified capabilities."
    ),
    "aip_reimpl": (
        "AIP-style authority adapter, reimplemented benchmark subset. Flat tool-scope "
        "strings cannot express exact resource boundaries or caveats, which the "
        "benign edge cases expose honestly."
    ),
}


def system_names() -> list[str]:
    """Return supported protocol names in canonical registry order."""

    return list(SYSTEM_ORDER)


def create_adapter(name: str) -> Adapter:
    """Instantiate a fresh adapter for ``name``."""

    try:
        factory = _FACTORIES[name]
    except KeyError as exc:
        known = ", ".join(SYSTEM_ORDER)
        raise ValueError(f"unknown system {name!r}; known systems: {known}") from exc
    return factory()


def get_protocol_info(name: str) -> ProtocolInfo:
    """Return contract metadata for one protocol."""

    adapter = create_adapter(name)
    caps = adapter.caps()
    ordered_caps = [capability for capability in Capability if capability in caps]
    return ProtocolInfo(
        name=adapter.name,
        version=adapter.version,
        reimplementation=bool(adapter.reimplementation),
        capabilities=ordered_caps,
        description=_DESCRIPTIONS.get(name, "Protocol adapter."),
        is_reference=(name == "vdap"),
        available=True,
    )


def protocol_infos() -> list[ProtocolInfo]:
    """Return metadata for every supported system."""

    return [get_protocol_info(name) for name in SYSTEM_ORDER]


def validate_system(name: str) -> str:
    """Validate a system name, raising ``ValueError`` when unknown."""

    if name not in _FACTORIES:
        known = ", ".join(SYSTEM_ORDER)
        raise ValueError(f"unknown system {name!r}; known systems: {known}")
    return name
