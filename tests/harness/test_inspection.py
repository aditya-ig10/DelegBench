"""Tests for token inspection across protocols and malformed inputs."""

from __future__ import annotations

import base64
import json

import pytest
from contracts.enums import Action
from contracts.inspection import ScopeDiff
from contracts.models import Scope

from delegbench.harness.inspection import (
    inspect_token_b64,
    inspect_token_bytes,
    link_bytes_for,
)
from delegbench.harness.runner import _set_adapter_clock
from delegbench.harness.systems import SYSTEM_ORDER, create_adapter
from delegbench.workloads import generate_preset


def _single_hop_invocation() -> tuple[object, object]:
    workload = generate_preset("quick", 0, depth=2, fan_out=1, max_nodes=8)
    invocation = next(inv for inv in workload.invocations if len(inv.chain_link_ids) == 1)
    return workload, invocation


def _max_hop_invocation() -> tuple[object, object]:
    workload = generate_preset("quick", 0, depth=2, fan_out=1, max_nodes=8)
    invocation = max(workload.invocations, key=lambda inv: len(inv.chain_link_ids))
    return workload, invocation


def _serialized_token_for(system: str, workload: object, invocation: object) -> bytes:
    adapter = create_adapter(system)
    adapter.setup("ed25519", 0)
    _set_adapter_clock(adapter, workload.config.now)
    handles = {
        agent_id: adapter.register_agent(agent_id)
        for agent_id in sorted({*invocation.chain_agent_ids, invocation.holder_agent_id})
    }
    token = adapter.issue_root(handles[invocation.chain_agent_ids[0]], invocation.chain_scopes[0])
    for index in range(1, len(invocation.chain_link_ids)):
        holder_agent = (
            invocation.chain_issuer_ids[index]
            if index < len(invocation.chain_issuer_ids)
            else invocation.chain_agent_ids[index - 1]
        )
        token = adapter.delegate(
            handles[holder_agent],
            token,
            handles[invocation.chain_agent_ids[index]],
            invocation.chain_scopes[index],
        )
    return adapter.serialize(token)


def test_inspect_single_hop_tokens_for_all_systems() -> None:
    workload, invocation = _single_hop_invocation()
    expected_scope = invocation.chain_scopes[0]
    for system in SYSTEM_ORDER:
        raw = _serialized_token_for(system, workload, invocation)
        encoded = base64.b64encode(raw).decode("ascii")
        result = inspect_token_b64(system, encoded)
        assert result.system == system
        assert result.suite is not None
        assert result.total_bytes == len(raw)
        assert result.generic_hex == raw.hex()
        assert result.generic_json is not None
        assert result.failing_step is None
        assert result.reason_code is None
        assert len(result.links) == 1
        link = result.links[0]
        assert link.index == 0
        assert link.scope is not None
        assert link.scope.resource == expected_scope.resource
        assert link.scope.actions == expected_scope.actions
        assert link.signature_algorithm is not None
        assert link.signature_valid is None
        assert link.parent_hash is None
        assert link.scope_diff_from_parent is None


def test_inspect_vdap_multihop_scope_diffs() -> None:
    workload, invocation = _max_hop_invocation()
    raw = _serialized_token_for("vdap", workload, invocation)
    result = inspect_token_bytes("vdap", raw)
    assert result.failing_step is None
    assert len(result.links) == len(invocation.chain_link_ids)
    for index, (link, expected_scope) in enumerate(
        zip(result.links, invocation.chain_scopes, strict=True)
    ):
        assert link.index == index
        assert link.scope is not None
        assert link.scope.resource == expected_scope.resource
        assert link.scope.actions == expected_scope.actions
        if index == 0:
            assert link.scope_diff_from_parent is None
        else:
            diff = link.scope_diff_from_parent
            assert isinstance(diff, ScopeDiff)
            assert diff.narrowing_ok is True
            assert diff.added_actions == []
            assert diff.parent_resource == invocation.chain_scopes[index - 1].resource
            assert diff.child_resource == expected_scope.resource
            assert link.failing_reason_codes == []


def test_inspect_flags_non_narrowing_child_scope() -> None:
    raw = json.dumps(
        {
            "v": 1,
            "suite": "ed25519",
            "links": [
                {
                    "index": 0,
                    "jti": "link-root",
                    "scope": {
                        "resource": "org/**",
                        "actions": ["read"],
                        "caveats": {},
                        "max_depth": 2,
                        "expires_at": 100.0,
                    },
                },
                {
                    "index": 1,
                    "jti": "link-child",
                    "parent": "link-root",
                    "scope": {
                        "resource": "org/**",
                        "actions": ["read", "delete"],
                        "caveats": {},
                        "max_depth": 2,
                        "expires_at": 200.0,
                    },
                },
            ],
        }
    ).encode("utf-8")
    result = inspect_token_bytes("vdap", raw)
    assert result.failing_step == "attenuation"
    assert result.reason_code == "scope_not_narrower"
    assert len(result.links) == 2
    child = result.links[1]
    assert child.scope is not None
    assert child.scope.actions == {Action.READ, Action.DELETE}
    diff = child.scope_diff_from_parent
    assert isinstance(diff, ScopeDiff)
    assert diff.narrowing_ok is False
    assert diff.added_actions == [Action.DELETE]
    assert diff.expiry_ok is False
    assert diff.depth_ok is True
    assert child.failing_reason_codes == ["scope_not_narrower"]


def test_inspect_handles_bad_base64_empty_and_malformed_bytes() -> None:
    with pytest.raises(ValueError, match="unknown system"):
        inspect_token_b64("not-a-system", "")

    bad_b64 = inspect_token_b64("vdap", "not base64%%%")
    assert bad_b64.failing_step == "base64"
    assert bad_b64.reason_code == "malformed_token"
    assert bad_b64.total_bytes == 0
    assert bad_b64.generic_hex is None
    assert bad_b64.generic_json is None
    assert bad_b64.links == []

    empty = inspect_token_b64("vdap", "")
    assert empty.failing_step == "decode"
    assert empty.reason_code == "malformed_token"
    assert empty.total_bytes == 0
    assert empty.generic_hex == ""
    assert empty.generic_json is None

    invalid = inspect_token_bytes("vdap", b"garbage")
    assert invalid.failing_step == "deserialize"
    assert invalid.reason_code == "malformed_token"
    assert invalid.total_bytes == 7
    assert invalid.generic_hex == b"garbage".hex()
    assert invalid.generic_json is None

    wrong_shape = inspect_token_bytes("vdap", b'{"v": 999, "suite": "ed25519", "links": []}')
    assert wrong_shape.failing_step == "deserialize"
    assert wrong_shape.generic_json is not None
    assert wrong_shape.generic_json["v"] == 999


def test_link_bytes_for_returns_copy_of_lengths() -> None:
    from contracts.models import Token

    token = Token(system="vdap", link_bytes=[11, 22, 33])
    lengths = link_bytes_for(token)
    assert list(lengths) == [11, 22, 33]
    token.link_bytes.append(44)
    assert list(lengths) == [11, 22, 33]


def test_scope_diff_resource_boundaries_for_flat_scope() -> None:
    from delegbench.harness.inspection import _scope_diff

    parent = Scope(resource="org/team", actions={Action.READ, Action.WRITE})
    child = Scope(resource="org/team", actions={Action.READ})
    diff = _scope_diff(parent, child)
    assert diff.narrowing_ok is True
    assert diff.added_actions == []
    assert diff.removed_actions == [Action.WRITE]
    assert diff.parent_expires_at is None and diff.child_expires_at is None
    assert diff.expiry_ok is True
    assert diff.depth_ok is True
