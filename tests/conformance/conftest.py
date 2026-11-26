"""Shared adapter conformance fixtures (extensible list of adapter factories)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

import pytest

from delegbench.adapters import Adapter
from delegbench.adapters.a1 import A1Adapter
from delegbench.adapters.aip_reimpl import AipReimplAdapter
from delegbench.adapters.biscuit import BiscuitAdapter
from delegbench.adapters.capweave import CapWeaveAdapter
from delegbench.adapters.macaroon import MacaroonAdapter
from delegbench.adapters.rfc8693 import Rfc8693Adapter


@dataclass(frozen=True)
class AdapterSpec:
    """One adapter under conformance: display name plus a factory.

    ``byte_deterministic`` is False when the underlying pinned library embeds
    fresh ephemeral keys/nonces in its wire format even for identical logical
    operations; such adapters are still checked for deterministic logical
    state, token identifiers and decisions.
    """

    name: str
    factory: Callable[[], Adapter]
    byte_deterministic: bool = True


# Later nodes can append their adapter factories to this list (or override the
# `adapter` fixture in their own conformance test module).
ADAPTER_SPECS: tuple[AdapterSpec, ...] = (
    AdapterSpec("rfc8693", Rfc8693Adapter),
    AdapterSpec("macaroon", MacaroonAdapter),
    AdapterSpec("biscuit", BiscuitAdapter, byte_deterministic=False),
    AdapterSpec("capweave", CapWeaveAdapter),
    AdapterSpec("a1", A1Adapter),
    AdapterSpec("aip_reimpl", AipReimplAdapter),
)


@pytest.fixture(params=ADAPTER_SPECS, ids=lambda spec: spec.name)
def adapter_spec(request: pytest.FixtureRequest) -> AdapterSpec:
    return request.param  # type: ignore[no-any-return]


@pytest.fixture
def adapter(adapter_spec: AdapterSpec) -> Adapter:
    return adapter_spec.factory()
