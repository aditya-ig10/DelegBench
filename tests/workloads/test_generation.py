"""Structural, coverage and edge-legal tests for N09 benign workloads."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import pytest
from contracts.enums import Action, OracleLabel, WorkloadPreset
from contracts.models import Request, Scope
from pydantic import ValidationError

from delegbench.oracle import ChainLink, is_subset, resource_matches
from delegbench.oracle import authorized as oracle_authorized
from delegbench.workloads import (
    LONG_PATH_SEGMENTS,
    NEAR_EXPIRY_MARGIN_SECONDS,
    ROOT_VALIDITY_SECONDS,
    SKEW_WINDOW_SECONDS,
    DelegationNode,
    EdgeCase,
    Workload,
    WorkloadConfig,
    config_for_preset,
    generate_preset,
    generate_workload,
)


def _validate_workload_invariants(workload: Workload) -> None:
    config = workload.config
    nodes = workload.nodes
    assert workload.seed == config.seed
    assert len(nodes) >= config.depth + 1
    roots = [node for node in nodes if node.parent_node_id is None]
    assert len(roots) == 1
    root = roots[0]
    assert root.depth == 0
    assert root.agent_id == "agent-0000"
    assert root.issuer_id == "principal-0000"
    assert root.scope.resource == config.root_resource
    assert root.scope.actions == set(config.actions)
    assert root.scope.max_depth == config.depth
    assert root.scope.expires_at == config.now + ROOT_VALIDITY_SECONDS

    by_node_id: dict[str, DelegationNode] = {}
    by_agent_id: dict[str, DelegationNode] = {}
    token_ids: set[str] = set()
    for node in nodes:
        assert node.node_id not in by_node_id
        assert node.agent_id not in by_agent_id
        assert node.token_id not in token_ids
        by_node_id[node.node_id] = node
        by_agent_id[node.agent_id] = node
        token_ids.add(node.token_id)
        assert 0 <= node.depth <= config.depth
        assert node.scope.actions, f"{node.node_id} has empty actions"
        assert node.scope.resource
        if node.parent_node_id is None:
            assert node.depth == 0
            assert node.parent_agent_id is None
        else:
            parent = by_node_id[node.parent_node_id]
            assert node.depth == parent.depth + 1
            assert node.parent_agent_id == parent.agent_id
            assert node.issuer_id == parent.agent_id
            assert is_subset(node.scope, parent.scope), (
                f"{node.node_id} scope is not a subset of {parent.node_id}"
            )
            if node.repeated_same_scope:
                assert node.scope == parent.scope

    children: dict[str, list[str]] = {}
    for node in nodes:
        if node.parent_node_id is not None:
            children.setdefault(node.parent_node_id, []).append(node.node_id)
    assert max((len(kids) for kids in children.values()), default=0) <= config.fan_out
    assert max(node.depth for node in nodes) == config.depth

    for node in nodes:
        depth_capped = node.scope.max_depth is not None and node.depth > node.scope.max_depth
        assert node.depth_capped == depth_capped
        if node.depth_capped:
            assert not children.get(node.node_id), "depth-capped node must be a leaf"
        else:
            assert node.scope.max_depth is None or node.depth <= node.scope.max_depth

    invocation_ids: set[str] = set()
    request_ids: set[str] = set()
    for invocation in workload.invocations:
        assert invocation.invocation_id not in invocation_ids
        assert invocation.request.request_id not in request_ids
        invocation_ids.add(invocation.invocation_id)
        request_ids.add(invocation.request.request_id)
        leaf = by_node_id[invocation.leaf_node_id]
        assert invocation.holder_agent_id == leaf.agent_id
        assert invocation.chain_scopes[-1] == leaf.scope

        expected_chain: list[DelegationNode] = []
        cursor: DelegationNode | None = leaf
        while cursor is not None:
            expected_chain.append(cursor)
            cursor = None if cursor.parent_node_id is None else by_node_id[cursor.parent_node_id]
        expected_chain.reverse()
        assert invocation.chain_scopes == [node.scope for node in expected_chain]
        assert invocation.chain_agent_ids == [node.agent_id for node in expected_chain]
        assert invocation.chain_link_ids == [node.token_id for node in expected_chain]
        assert invocation.chain_issuer_ids == [node.issuer_id for node in expected_chain]
        assert set(invocation.revoked_set) <= set(invocation.chain_link_ids)

        oracle_links = [
            ChainLink(
                scope=node.scope,
                token_id=node.token_id,
                issuer_id=node.issuer_id,
            )
            for node in expected_chain
        ]
        expected_allowed = oracle_authorized(
            oracle_links,
            invocation.request,
            invocation.now,
            revoked_set=frozenset(invocation.revoked_set),
        )
        expected_label = OracleLabel.AUTHORIZED if expected_allowed else OracleLabel.UNAUTHORIZED
        assert invocation.oracle_label == expected_label
        if invocation.edge_case is not None:
            assert invocation.oracle_label == OracleLabel.AUTHORIZED
            assert invocation.workload_case == invocation.edge_case.value
        elif invocation.oracle_label == OracleLabel.AUTHORIZED:
            assert invocation.workload_case == "authorized_normal"
        else:
            assert invocation.workload_case.startswith("unauthorized_")

    stats = workload.stats
    assert stats.node_count == len(nodes)
    assert stats.invocation_count == len(workload.invocations)
    assert stats.authorized_count == sum(
        inv.oracle_label == OracleLabel.AUTHORIZED for inv in workload.invocations
    )
    assert stats.unauthorized_count == stats.invocation_count - stats.authorized_count
    edge_counts = Counter(
        inv.edge_case.value for inv in workload.invocations if inv.edge_case is not None
    )
    assert stats.edge_legal_count == sum(edge_counts.values())
    assert stats.edge_case_counts == dict(sorted(edge_counts.items()))
    assert stats.edge_legal_fraction == pytest.approx(
        stats.edge_legal_count / stats.invocation_count
    )
    assert workout_fraction(workload) == pytest.approx(stats.edge_legal_fraction)
    assert stats.max_depth_observed == max(node.depth for node in nodes)
    assert stats.max_fan_out_observed == max((len(kids) for kids in children.values()), default=0)


def workout_fraction(workload: Workload) -> float:
    return sum(1 for inv in workload.invocations if inv.edge_case is not None) / len(
        workload.invocations
    )


@pytest.mark.parametrize("depth", range(1, 9))
def test_depth_range_1_to_8_produces_valid_dags(depth: int) -> None:
    config = WorkloadConfig(
        seed=3,
        depth=depth,
        fan_out=3,
        max_nodes=max(14, depth + 1),
    )
    workload = generate_workload(config)
    _validate_workload_invariants(workload)
    assert workload.stats.max_depth_observed == depth


@pytest.mark.parametrize("fan_out", range(1, 11))
def test_fan_out_range_1_to_10_produces_valid_dags(fan_out: int) -> None:
    config = WorkloadConfig(
        seed=5,
        depth=3,
        fan_out=fan_out,
        max_nodes=30,
    )
    workload = generate_workload(config)
    _validate_workload_invariants(workload)
    assert workload.stats.max_fan_out_observed == min(fan_out, workload.stats.node_count - 1)
    if fan_out == 1:
        assert workload.stats.max_fan_out_observed == 1


@pytest.mark.parametrize("strategy", ["uniform", "skewed", "adversarially_tight"])
def test_all_narrowing_strategies_produce_valid_dags(strategy: str) -> None:
    for depth, fan_out, max_nodes in ((1, 1, 8), (4, 3, 30), (8, 10, 40)):
        config = WorkloadConfig(
            seed=9,
            depth=depth,
            fan_out=fan_out,
            max_nodes=max_nodes,
            narrowing_strategy=strategy,
        )
        workload = generate_workload(config)
        _validate_workload_invariants(workload)
        assert workload.stats.edge_legal_fraction >= 0.15


def test_config_validation_rejects_out_of_range_values() -> None:
    with pytest.raises(ValidationError):
        WorkloadConfig(depth=0)
    with pytest.raises(ValidationError):
        WorkloadConfig(depth=9)
    with pytest.raises(ValidationError):
        WorkloadConfig(fan_out=0)
    with pytest.raises(ValidationError):
        WorkloadConfig(fan_out=11)
    with pytest.raises(ValidationError):
        WorkloadConfig(max_nodes=2, depth=3)
    with pytest.raises(ValidationError):
        WorkloadConfig(root_resource="org/only-literal")
    with pytest.raises(ValidationError):
        WorkloadConfig(root_resource="**")
    with pytest.raises(ValidationError):
        WorkloadConfig(edge_case_target=0.10)
    with pytest.raises(ValidationError):
        WorkloadConfig(narrowing_strategy="random")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        WorkloadConfig(actions=[])
    with pytest.raises(ValidationError):
        WorkloadConfig(now=float("nan"))


def test_preset_mapping_and_overrides() -> None:
    quick = config_for_preset(WorkloadPreset.QUICK, 1)
    assert (quick.depth, quick.fan_out, quick.max_nodes) == (2, 2, 10)
    standard = config_for_preset("standard", 1)
    assert (standard.depth, standard.fan_out, standard.max_nodes) == (4, 3, 48)
    full = config_for_preset("full", 1)
    assert (full.depth, full.fan_out, full.max_nodes) == (8, 10, 160)
    custom = config_for_preset("custom", 7, depth=5, fan_out=6)
    assert custom.preset == WorkloadPreset.CUSTOM
    assert custom.seed == 7
    assert custom.depth == 5
    assert custom.fan_out == 6
    assert generate_preset("quick", 2, depth=2).config == config_for_preset("quick", 2, depth=2)


def test_standard_preset_edge_legal_fraction_and_types() -> None:
    for seed in (1, 2, 3, 4, 5):
        workload = generate_preset("standard", seed)
        _validate_workload_invariants(workload)
        assert workload.stats.edge_legal_fraction >= 0.15
        assert workload.stats.edge_legal_fraction >= workload.config.edge_case_target
        assert set(workload.stats.edge_case_counts) == {case.value for case in EdgeCase}
    workload = generate_preset("standard", 1)
    assert workload.stats.edge_legal_count == 48
    assert workload.stats.invocation_count == 192
    assert workload.stats.edge_legal_fraction == pytest.approx(0.25)
    assert all(
        inv.oracle_label == OracleLabel.AUTHORIZED
        for inv in workload.invocations
        if inv.edge_case is not None
    )


def test_quick_and_full_presets_include_all_edge_types() -> None:
    for preset in ("quick", "full"):
        workload = generate_preset(preset, 1)
        _validate_workload_invariants(workload)
        assert workload.stats.edge_legal_fraction >= 0.15
        assert {case.value for case in EdgeCase} <= set(workload.stats.edge_case_counts)


def test_edge_legal_semantics() -> None:
    workload = generate_preset("standard", 1)
    by_node = {node.node_id: node for node in workload.nodes}
    by_node_list = sorted(workload.nodes, key=lambda node: node.node_id)
    index_by_id = {node.node_id: idx for idx, node in enumerate(workload.nodes)}
    checked: set[EdgeCase] = set()
    concurrent_by_parent: dict[str, list[str]] = {}
    for invocation in workload.invocations:
        edge_case = invocation.edge_case
        if edge_case is None:
            continue
        checked.add(edge_case)
        leaf = by_node[invocation.leaf_node_id]
        leaf_scope = invocation.chain_scopes[-1]
        assert invocation.oracle_label == OracleLabel.AUTHORIZED
        if edge_case == EdgeCase.EXACT_BOUNDARY_SCOPE:
            expected_resource = leaf_scope.resource
            for segment in ("**",):
                if expected_resource == segment:
                    expected_resource = "boundary"
                elif expected_resource.endswith("/" + segment):
                    expected_resource = expected_resource[: -(len(segment) + 1)]
            expected_resource = (
                "/".join(
                    "boundary" if seg == "*" else seg for seg in expected_resource.split("/") if seg
                )
                or "boundary"
            )
            assert invocation.request.resource == expected_resource
            assert resource_matches(leaf_scope.resource, invocation.request.resource)
            assert invocation.request.action in leaf_scope.actions
            if "max_amount" in leaf_scope.caveats:
                assert invocation.request.args["amount"] == leaf_scope.caveats["max_amount"]
            if "min_clearance" in leaf_scope.caveats:
                assert invocation.request.args["clearance"] == leaf_scope.caveats["min_clearance"]
        elif edge_case == EdgeCase.NEAR_EXPIRY_WITHIN_SKEW:
            assert leaf_scope.expires_at is not None
            assert invocation.now < leaf_scope.expires_at
            margin = leaf_scope.expires_at - invocation.now
            assert margin == pytest.approx(NEAR_EXPIRY_MARGIN_SECONDS)
            assert 0 < margin <= SKEW_WINDOW_SECONDS
        elif edge_case == EdgeCase.MAX_DEPTH:
            root_scope = invocation.chain_scopes[0]
            assert root_scope.max_depth == workload.config.depth
            assert len(invocation.chain_scopes) - 1 == root_scope.max_depth
            assert leaf.depth == workload.config.depth
            assert leaf_scope.max_depth == workload.config.depth
        elif edge_case == EdgeCase.CONCURRENT_SIBLINGS:
            assert leaf.parent_node_id is not None
            concurrent_by_parent.setdefault(leaf.parent_node_id, []).append(invocation.leaf_node_id)
        elif edge_case == EdgeCase.SAME_SCOPE_REDELEGATION:
            assert leaf.repeated_same_scope
            assert leaf.parent_node_id is not None
            parent = by_node[leaf.parent_node_id]
            assert invocation.chain_scopes[-1] == parent.scope
            assert len(invocation.chain_scopes) >= 2
        elif edge_case == EdgeCase.LONG_RESOURCE_PATH:
            assert len([seg for seg in leaf_scope.resource.split("/") if seg]) >= LONG_PATH_SEGMENTS
            request_segments = [seg for seg in invocation.request.resource.split("/") if seg]
            assert len(request_segments) >= LONG_PATH_SEGMENTS
            assert resource_matches(leaf_scope.resource, invocation.request.resource)
    assert checked == set(EdgeCase)
    assert any(len(ids) >= 2 for ids in concurrent_by_parent.values())
    assert len(by_node_list) == len(index_by_id)


def test_authorized_action_mix_covers_read_write_delete() -> None:
    for strategy in ("uniform", "skewed", "adversarially_tight"):
        workload = generate_preset("standard", 1, narrowing_strategy=strategy)
        actions = {
            invocation.request.action
            for invocation in workload.invocations
            if invocation.oracle_label == OracleLabel.AUTHORIZED
        }
        assert {Action.READ, Action.WRITE, Action.DELETE} <= actions


def test_unauthorized_requests_exist_and_cover_kinds() -> None:
    workload = generate_preset("standard", 1)
    unauthorized = [
        inv for inv in workload.invocations if inv.oracle_label == OracleLabel.UNAUTHORIZED
    ]
    assert unauthorized
    kinds = set(workload.stats.unauthorized_case_counts)
    assert {
        "unauthorized_out_of_scope_resource",
        "unauthorized_wrong_action",
        "unauthorized_caveat_violation",
        "unauthorized_expired",
        "unauthorized_depth_exceeded",
        "unauthorized_revoked_link",
    } <= kinds
    for invocation in unauthorized:
        assert invocation.edge_case is None
        assert invocation.workload_case.startswith("unauthorized_")
    depth_exceeded = [
        inv for inv in unauthorized if inv.workload_case == "unauthorized_depth_exceeded"
    ]
    assert depth_exceeded
    for invocation in depth_exceeded:
        leaf = next(n for n in workload.nodes if n.node_id == invocation.leaf_node_id)
        assert leaf.depth_capped
        assert leaf.scope.max_depth is not None
        assert leaf.depth > leaf.scope.max_depth


def test_long_resource_path_segments_are_long() -> None:
    workload = generate_preset("standard", 1)
    long_invocations = [
        inv for inv in workload.invocations if inv.edge_case == EdgeCase.LONG_RESOURCE_PATH
    ]
    assert long_invocations
    for invocation in long_invocations:
        leaf_scope = invocation.chain_scopes[-1]
        assert len([seg for seg in leaf_scope.resource.split("/") if seg]) >= (
            LONG_PATH_SEGMENTS + 1
        )
        assert (
            len([seg for seg in invocation.request.resource.split("/") if seg])
            >= LONG_PATH_SEGMENTS
        )


def test_canonical_dict_json_roundtrip_and_stats_metadata() -> None:
    workload = generate_preset("quick", 1)
    payload = json.loads(workload.canonical_json())
    assert payload["seed"] == 1
    assert payload["config"]["preset"] == "quick"
    assert payload["stats"]["edge_legal_fraction"] == workload.edge_legal_fraction
    assert len(payload["nodes"]) == len(workload.nodes)
    assert len(payload["invocations"]) == len(workload.invocations)
    assert workload.root.node_id == workload.nodes[0].node_id


def test_custom_root_resource_and_action_pool_still_valid() -> None:
    config = WorkloadConfig(
        seed=4,
        depth=3,
        fan_out=2,
        max_nodes=16,
        root_resource="acme/data/**",
        actions=[Action.READ, Action.WRITE, Action.DELETE, Action.INVOKE],
    )
    workload = generate_workload(config)
    _validate_workload_invariants(workload)
    assert workload.nodes[0].scope.resource == "acme/data/**"
    assert workload.nodes[0].scope.actions == set(config.actions)
    for invocation in workload.invocations:
        assert invocation.request.resource
        assert invocation.request.resource != "org-outside/blocked/req-0000"
    assert workload.stats.edge_legal_fraction >= 0.15


def test_included_scopes_are_pydantic_scope_instances() -> None:
    workload = generate_preset("quick", 1)
    for node in workload.nodes:
        assert isinstance(node.scope, Scope)
    for invocation in workload.invocations:
        assert isinstance(invocation.request, Request)
        assert all(isinstance(scope, Scope) for scope in invocation.chain_scopes)


def test_workload_generator_does_not_read_files() -> None:
    source_dir = Path(__file__).resolve().parents[2] / "src" / "delegbench" / "workloads"
    for path in sorted(source_dir.rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        assert "open(" not in text
