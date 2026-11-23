"""VDAP token serialization, deserialization and canonicalization tests."""

from __future__ import annotations

import json
from typing import Any

import pytest
from contracts.models import Token

from delegbench.adapters.vdap._codec import canonical_json
from tests.vdap.helpers import (
    build_chain,
    fresh_request,
    make_adapter,
    raw_links,
    raw_token,
)


def test_serialize_deserialize_round_trip_and_determinism() -> None:
    adapter, clock = make_adapter("ed25519", 21)
    chain = build_chain(adapter, 2, suite_name="ed25519", clock=clock)
    tok = chain.token(2)
    raw1 = adapter.serialize(tok)
    raw2 = adapter.serialize(tok)
    assert raw1 == raw2
    assert raw1 == canonical_json(json.loads(raw1))
    restored = adapter.deserialize(raw1)
    assert restored.system == "vdap"
    assert restored.suite == "ed25519"
    assert restored.token_id == tok.token_id
    assert restored.chain_depth == tok.chain_depth
    assert restored.payload == tok.payload
    assert restored.link_bytes == [len(canonical_json(link)) for link in raw_links(adapter, tok)]
    req = fresh_request(chain, "roundtrip")
    decision = adapter.invoke(chain.holder(2), restored, req)
    assert decision.allow is True
    assert decision.reason_code == "allowed"
    assert decision.trace[-1] == "allowed"


def test_serialize_falls_back_to_envelope_suite() -> None:
    adapter, clock = make_adapter("ed25519", 22)
    chain = build_chain(adapter, 1, suite_name="ed25519", clock=clock)
    links = raw_links(adapter, chain.token(1))
    tok = Token(
        system="vdap",
        suite="ed25519",
        payload={"v": 1, "links": links},
    )
    raw = adapter.serialize(tok)
    restored = adapter.deserialize(raw)
    assert restored.suite == "ed25519"
    assert restored.token_id == chain.token(1).token_id
    assert restored.link_bytes == [len(canonical_json(link)) for link in links]


def test_deserialize_without_jti_sets_token_id_none() -> None:
    adapter, _ = make_adapter("ed25519", 23)
    payload = {
        "v": 1,
        "suite": "ed25519",
        "links": [{"v": 1, "sub": "x"}],
    }
    raw = json.dumps(payload).encode()
    tok = adapter.deserialize(raw)
    assert tok.token_id is None
    assert tok.chain_depth == 0


def test_deserialize_noncanonical_link_value_records_zero_bytes() -> None:
    adapter, _ = make_adapter("ed25519", 24)
    raw = b'{"v":1,"suite":"ed25519","links":[{"not_before": NaN}]}'
    tok = adapter.deserialize(raw)
    assert tok.link_bytes == [0]
    assert tok.chain_depth == 0
    assert tok.token_id is None


def test_serialize_rejects_unserializable_payloads() -> None:
    adapter, _ = make_adapter("ed25519", 25)
    cases: list[Token] = [
        Token(system="vdap", suite="ed25519", payload={"v": 1, "links": []}),
        Token(system="vdap", suite="ed25519", payload={"v": 1, "links": [1]}),
        Token(system="vdap", suite=None, payload={"v": 1, "links": [{"a": 1}]}),
        Token(
            system="vdap",
            suite="ed25519",
            payload={"v": 1, "suite": "ed25519", "links": [{"x": float("nan")}]},
        ),
    ]
    for case in cases:
        with pytest.raises(ValueError, match="token is not serializable"):
            adapter.serialize(case)


def test_deserialize_rejects_malformed_wire_bytes() -> None:
    adapter, _ = make_adapter("ed25519", 26)
    cases: list[bytes] = [
        b"",
        b"\xff\xfe",
        b"{not json",
        b"[]",
        json.dumps({"v": 2, "suite": "ed25519", "links": [{}]}).encode(),
        json.dumps({"v": 1, "suite": "", "links": [{}]}).encode(),
        json.dumps({"v": 1, "suite": "ed25519"}).encode(),
        json.dumps({"v": 1, "suite": "ed25519", "links": []}).encode(),
        json.dumps({"v": 1, "suite": "ed25519", "links": ["x"]}).encode(),
    ]
    for case in cases:
        with pytest.raises(ValueError):
            adapter.deserialize(case)


def test_link_bytes_match_per_link_canonical_length() -> None:
    adapter, clock = make_adapter("ed25519", 27)
    chain = build_chain(adapter, 3, suite_name="ed25519", clock=clock)
    tok = chain.token(3)
    links = raw_links(adapter, tok)
    assert len(tok.link_bytes) == 4
    assert tok.link_bytes == [len(canonical_json(link)) for link in links]
    assert all(size > 0 for size in tok.link_bytes)
    assert tok.payload["links"] == links
    assert tok.chain_depth == 3


def test_deserialize_non_object_after_json_parse() -> None:
    adapter, _ = make_adapter("ed25519", 28)
    for raw in [b"null", b'"str"', b"3", b"true"]:
        with pytest.raises(ValueError, match="VDAP token"):
            adapter.deserialize(raw)


def test_serialize_does_not_mutate_token() -> None:
    adapter, clock = make_adapter("ed25519", 29)
    chain = build_chain(adapter, 1, suite_name="ed25519", clock=clock)
    tok = chain.token(1)
    before: Any = tok.model_dump()
    adapter.serialize(tok)
    assert tok.model_dump() == before


def test_raw_token_helper_builds_unvalidated_envelope() -> None:
    adapter, clock = make_adapter("ed25519", 30)
    chain = build_chain(adapter, 1, suite_name="ed25519", clock=clock)
    links = raw_links(adapter, chain.token(1))
    tok = raw_token(adapter, links)
    assert tok.system == "vdap"
    assert tok.payload["links"] == links
