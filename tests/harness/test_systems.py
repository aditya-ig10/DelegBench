"""Tests for the protocol system registry used by harness/API/CLI."""

from __future__ import annotations

import pytest
from contracts.enums import Capability

from delegbench.harness.systems import (
    SYSTEM_ORDER,
    create_adapter,
    get_protocol_info,
    protocol_infos,
    system_names,
    validate_system,
)


def test_system_order_and_protocol_metadata() -> None:
    assert system_names() == list(SYSTEM_ORDER)
    assert SYSTEM_ORDER == (
        "vdap",
        "rfc8693",
        "macaroon",
        "biscuit",
        "capweave",
        "a1",
        "aip_reimpl",
    )
    infos = protocol_infos()
    assert [info.name for info in infos] == list(SYSTEM_ORDER)
    reimplemented = {info.name: info.reimplementation for info in infos}
    assert reimplemented == {
        "vdap": False,
        "rfc8693": True,
        "macaroon": False,
        "biscuit": False,
        "capweave": False,
        "a1": True,
        "aip_reimpl": True,
    }
    assert [info.name for info in infos if info.is_reference] == ["vdap"]
    order = list(Capability)
    for info in infos:
        adapter = create_adapter(info.name)
        assert info.available is True
        assert info.description
        assert info.version == adapter.version
        assert info.reimplementation is adapter.reimplementation
        assert set(info.capabilities) == adapter.caps()
        assert info.capabilities == [cap for cap in order if cap in adapter.caps()]
        assert len(info.capabilities) == len(set(info.capabilities))


def test_create_adapter_is_fresh_and_validates_system_names() -> None:
    first = create_adapter("vdap")
    second = create_adapter("vdap")
    assert first is not second
    assert validate_system("vdap") == "vdap"
    assert get_protocol_info("vdap").name == "vdap"

    with pytest.raises(ValueError, match="unknown system"):
        create_adapter("not-a-system")
    with pytest.raises(ValueError, match="unknown system"):
        validate_system("not-a-system")
    with pytest.raises(ValueError, match="vdap"):
        create_adapter("not-a-system")
