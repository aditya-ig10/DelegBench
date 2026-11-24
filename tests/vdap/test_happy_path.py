"""Happy-path runs across every registered PQC suite and multiple chain depths."""

from __future__ import annotations

import pytest

from delegbench.adapters.vdap import VdapAdapter
from delegbench.pqc import SUITE_IDS
from tests.vdap.helpers import Chain, build_chain, fresh_request, make_adapter

FULL_TRACE = [
    "setup:ok",
    "token_parse:ok",
    "suite_allowed:ok",
    "identity:ok",
    "chain_binding:ok",
    "attenuation:ok",
    "temporal:ok",
    "pop:ok",
    "replay:ok",
    "revocation:ok",
    "authorization:ok",
    "allowed",
]


@pytest.fixture(scope="module", params=SUITE_IDS)
def long_chain(request: pytest.FixtureRequest) -> tuple[str, Chain]:
    suite = str(request.param)
    adapter, clock = make_adapter(suite, 11)
    chain = build_chain(adapter, 8, suite_name=suite, clock=clock)
    return suite, chain


@pytest.mark.parametrize("depth", [1, 4, 8])
def test_allowed_at_depths_for_every_suite(
    long_chain: tuple[str, Chain],
    depth: int,
) -> None:
    suite, chain = long_chain
    req = fresh_request(chain, f"happy-{suite}-{depth}")
    decision = chain.adapter.invoke(chain.holder(depth), chain.token(depth), req)
    assert decision.allow is True, (suite, depth, decision)
    assert decision.reason_code == "allowed"
    assert decision.trace == FULL_TRACE
    assert chain.token(depth).chain_depth == depth


def test_slhdsa_signature_sizes_are_large_but_bounded() -> None:
    adapter, _ = make_adapter("slhdsa-sha2-128s", 12)
    root = adapter.register_agent("root")
    from tests.vdap.helpers import root_scope

    tok = adapter.issue_root(root, root_scope())
    assert tok.link_bytes
    assert tok.link_bytes[0] > 1000
    assert isinstance(adapter, VdapAdapter)
