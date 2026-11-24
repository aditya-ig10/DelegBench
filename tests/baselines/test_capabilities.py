"""Capability flag honesty for N08 baseline adapters."""

from contracts.enums import Capability

from delegbench.adapters.biscuit import BiscuitAdapter
from delegbench.adapters.macaroon import MacaroonAdapter
from delegbench.adapters.rfc8693 import Rfc8693Adapter


def test_rfc8693_flags_are_honest() -> None:
    adapter = Rfc8693Adapter()
    assert adapter.name == "rfc8693"
    assert adapter.version
    assert adapter.reimplementation is True
    assert adapter.caps() == {Capability.ATTENUATION, Capability.REVOCATION}
    assert not adapter.caps() & {
        Capability.OFFLINE_VERIFY,
        Capability.POP,
        Capability.REPLAY_PROTECTION,
        Capability.PQC,
        Capability.CHAIN_BINDING,
        Capability.AGGREGATE_POLICY,
        Capability.DOWNGRADE_PROTECTION,
    }


def test_macaroon_flags_are_honest() -> None:
    adapter = MacaroonAdapter()
    assert adapter.name == "macaroon"
    assert adapter.version
    assert adapter.reimplementation is False
    assert adapter.caps() == {
        Capability.ATTENUATION,
        Capability.OFFLINE_VERIFY,
        Capability.REVOCATION,
    }
    assert not adapter.caps() & {
        Capability.POP,
        Capability.REPLAY_PROTECTION,
        Capability.PQC,
        Capability.CHAIN_BINDING,
        Capability.AGGREGATE_POLICY,
        Capability.DOWNGRADE_PROTECTION,
    }


def test_biscuit_flags_are_honest() -> None:
    adapter = BiscuitAdapter()
    assert adapter.name == "biscuit"
    assert adapter.version
    assert adapter.reimplementation is False
    assert adapter.caps() == {
        Capability.ATTENUATION,
        Capability.OFFLINE_VERIFY,
        Capability.REVOCATION,
    }
    assert not adapter.caps() & {
        Capability.POP,
        Capability.REPLAY_PROTECTION,
        Capability.PQC,
        Capability.CHAIN_BINDING,
        Capability.AGGREGATE_POLICY,
        Capability.DOWNGRADE_PROTECTION,
    }
