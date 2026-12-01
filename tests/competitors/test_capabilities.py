"""Capability-flag honesty for N11 competitor adapters."""

from contracts.enums import Capability

from delegbench.adapters.a1 import A1Adapter
from delegbench.adapters.aip_reimpl import AipReimplAdapter
from delegbench.adapters.capweave import CapWeaveAdapter


def test_capweave_flags_are_honest() -> None:
    adapter = CapWeaveAdapter()
    assert adapter.name == "capweave"
    assert adapter.version == "0.1.1"
    assert adapter.reimplementation is False
    assert adapter.caps() == {
        Capability.ATTENUATION,
        Capability.CHAIN_BINDING,
        Capability.POP,
        Capability.REPLAY_PROTECTION,
        Capability.REVOCATION,
        Capability.OFFLINE_VERIFY,
    }
    assert not adapter.caps() & {
        Capability.PQC,
        Capability.AGGREGATE_POLICY,
        Capability.DOWNGRADE_PROTECTION,
    }


def test_a1_flags_are_honest() -> None:
    adapter = A1Adapter()
    assert adapter.name == "a1"
    assert adapter.version
    assert adapter.reimplementation is True
    assert adapter.caps() == {
        Capability.ATTENUATION,
        Capability.CHAIN_BINDING,
        Capability.OFFLINE_VERIFY,
        Capability.REVOCATION,
        Capability.REPLAY_PROTECTION,
    }
    assert not adapter.caps() & {
        Capability.POP,
        Capability.PQC,
        Capability.AGGREGATE_POLICY,
        Capability.DOWNGRADE_PROTECTION,
    }


def test_aip_reimpl_flags_are_honest() -> None:
    adapter = AipReimplAdapter()
    assert adapter.name == "aip_reimpl"
    assert adapter.version
    assert adapter.reimplementation is True
    assert adapter.caps() == {
        Capability.ATTENUATION,
        Capability.CHAIN_BINDING,
        Capability.OFFLINE_VERIFY,
    }
    assert not adapter.caps() & {
        Capability.POP,
        Capability.REVOCATION,
        Capability.REPLAY_PROTECTION,
        Capability.PQC,
        Capability.AGGREGATE_POLICY,
        Capability.DOWNGRADE_PROTECTION,
    }
