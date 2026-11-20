"""Public workload models for DelegBench benign workloads (N09).

The models describe a deterministic delegation DAG and a list of invocations
whose ground-truth labels are produced exclusively by the oracle.  All models
use strict schemas (unknown fields rejected) and canonical JSON serialization
that normalizes scope action sets and caveat key ordering.
"""

from __future__ import annotations

import json
import math
from enum import StrEnum
from typing import Annotated, Literal, Self

from contracts.enums import Action, OracleLabel, WorkloadPreset
from contracts.models import ContractModel, Request, Scope
from pydantic import Field, PlainSerializer, field_validator, model_validator

NarrowingStrategy = Literal["uniform", "skewed", "adversarially_tight"]


def scope_to_canonical(scope: Scope) -> dict[str, object]:
    """Serialize a Scope with sorted actions and caveat keys."""

    return {
        "resource": scope.resource,
        "actions": sorted(action.value for action in scope.actions),
        "caveats": {key: scope.caveats[key] for key in sorted(scope.caveats)},
        "expires_at": scope.expires_at,
        "max_depth": scope.max_depth,
    }


CanonicalScope = Annotated[
    Scope, PlainSerializer(scope_to_canonical, return_type=dict[str, object])
]


class EdgeCase(StrEnum):
    """Edge-legal benign case types deliberately included in workloads."""

    EXACT_BOUNDARY_SCOPE = "exact_boundary_scope"
    NEAR_EXPIRY_WITHIN_SKEW = "near_expiry_within_skew"
    MAX_DEPTH = "max_depth"
    CONCURRENT_SIBLINGS = "concurrent_siblings"
    SAME_SCOPE_REDELEGATION = "same_scope_redelegation"
    LONG_RESOURCE_PATH = "long_resource_path"


class WorkloadConfig(ContractModel):
    """Complete, reproducible configuration for one benign workload."""

    seed: int = 0
    preset: WorkloadPreset = WorkloadPreset.STANDARD
    depth: int = Field(default=4, ge=1, le=8)
    fan_out: int = Field(default=3, ge=1, le=10)
    narrowing_strategy: NarrowingStrategy = "uniform"
    actions: list[Action] = Field(
        default_factory=lambda: [Action.READ, Action.WRITE, Action.DELETE]
    )
    invocations_per_node: int = Field(default=4, ge=2, le=12)
    edge_case_target: float = Field(default=0.25, ge=0.15, le=1.0)
    root_resource: str = "org/**"
    now: float = 0.0
    max_nodes: int = Field(default=48, ge=2, le=500)
    include_unauthorized: bool = True

    @field_validator("actions")
    @classmethod
    def _validate_actions(cls, value: list[Action]) -> list[Action]:
        if not value:
            raise ValueError("actions must not be empty")
        if len(set(value)) != len(value):
            raise ValueError("actions must not contain duplicates")
        return value

    @model_validator(mode="after")
    def _validate_consistency(self) -> Self:
        if not math.isfinite(self.now):
            raise ValueError("now must be finite")
        if self.max_nodes < self.depth + 1:
            raise ValueError("max_nodes must be at least depth + 1 to fit the spine")
        segments = [seg for seg in self.root_resource.split("/") if seg]
        if not segments or segments[-1] != "**":
            raise ValueError("root_resource must end with /**")
        prefix = segments[:-1]
        if not prefix or not any(seg not in {"*", "**"} for seg in prefix):
            raise ValueError("root_resource needs at least one literal prefix segment")
        if any(seg == "**" for seg in prefix):
            raise ValueError("root_resource may only use ** as its final segment")
        if any("*" in seg and seg not in {"*", "**"} for seg in segments):
            raise ValueError("only whole-segment wildcards (* and **) are supported")
        return self


class DelegationNode(ContractModel):
    """One agent/link in the delegation DAG (root is depth 0)."""

    node_id: str
    agent_id: str
    issuer_id: str
    parent_node_id: str | None = None
    parent_agent_id: str | None = None
    depth: int = Field(ge=0, le=8)
    token_id: str
    scope: CanonicalScope
    repeated_same_scope: bool = False
    depth_capped: bool = False


class WorkloadInvocation(ContractModel):
    """One request plus the chain that presents it, labelled by the oracle."""

    invocation_id: str
    request: Request
    holder_agent_id: str
    leaf_node_id: str
    chain_scopes: list[CanonicalScope]
    chain_agent_ids: list[str]
    chain_link_ids: list[str]
    chain_issuer_ids: list[str]
    revoked_set: list[str] = Field(default_factory=list)
    now: float
    oracle_label: OracleLabel
    edge_case: EdgeCase | None = None
    workload_case: str


class WorkloadStats(ContractModel):
    """Deterministic metadata counts for a generated workload."""

    node_count: int
    invocation_count: int
    authorized_count: int
    unauthorized_count: int
    edge_legal_count: int
    edge_legal_fraction: float
    edge_case_counts: dict[str, int]
    unauthorized_case_counts: dict[str, int]
    max_depth_observed: int
    max_fan_out_observed: int


class Workload(ContractModel):
    """A complete benign delegation workload, reproducible from its seed."""

    config: WorkloadConfig
    seed: int
    nodes: list[DelegationNode]
    invocations: list[WorkloadInvocation]
    stats: WorkloadStats

    @property
    def edge_legal_fraction(self) -> float:
        return self.stats.edge_legal_fraction

    @property
    def root(self) -> DelegationNode:
        for node in self.nodes:
            if node.depth == 0:
                return node
        raise ValueError("workload has no root node")

    def canonical_dict(self) -> dict[str, object]:
        """Return a JSON-ready dict with normalized set/dict ordering."""

        return {
            "config": self.config.model_dump(mode="json"),
            "seed": self.seed,
            "nodes": [_node_canonical(node) for node in self.nodes],
            "invocations": [_invocation_canonical(inv) for inv in self.invocations],
            "stats": _stats_canonical(self.stats),
        }

    def canonical_json(self) -> str:
        """Return the deterministic canonical JSON serialization of the workload."""

        return json.dumps(
            self.canonical_dict(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )


def _request_to_canonical(request: Request) -> dict[str, object]:
    return {
        "request_id": request.request_id,
        "resource": request.resource,
        "action": request.action.value,
        "args": request.args,
        "audience": request.audience,
    }


def _node_canonical(node: DelegationNode) -> dict[str, object]:
    return {
        "node_id": node.node_id,
        "agent_id": node.agent_id,
        "issuer_id": node.issuer_id,
        "parent_node_id": node.parent_node_id,
        "parent_agent_id": node.parent_agent_id,
        "depth": node.depth,
        "token_id": node.token_id,
        "scope": scope_to_canonical(node.scope),
        "repeated_same_scope": node.repeated_same_scope,
        "depth_capped": node.depth_capped,
    }


def _invocation_canonical(invocation: WorkloadInvocation) -> dict[str, object]:
    return {
        "invocation_id": invocation.invocation_id,
        "request": _request_to_canonical(invocation.request),
        "holder_agent_id": invocation.holder_agent_id,
        "leaf_node_id": invocation.leaf_node_id,
        "chain_scopes": [scope_to_canonical(scope) for scope in invocation.chain_scopes],
        "chain_agent_ids": list(invocation.chain_agent_ids),
        "chain_link_ids": list(invocation.chain_link_ids),
        "chain_issuer_ids": list(invocation.chain_issuer_ids),
        "revoked_set": sorted(invocation.revoked_set),
        "now": invocation.now,
        "oracle_label": invocation.oracle_label.value,
        "edge_case": None if invocation.edge_case is None else invocation.edge_case.value,
        "workload_case": invocation.workload_case,
    }


def _stats_canonical(stats: WorkloadStats) -> dict[str, object]:
    return {
        "node_count": stats.node_count,
        "invocation_count": stats.invocation_count,
        "authorized_count": stats.authorized_count,
        "unauthorized_count": stats.unauthorized_count,
        "edge_legal_count": stats.edge_legal_count,
        "edge_legal_fraction": stats.edge_legal_fraction,
        "edge_case_counts": {
            key: stats.edge_case_counts[key] for key in sorted(stats.edge_case_counts)
        },
        "unauthorized_case_counts": {
            key: stats.unauthorized_case_counts[key]
            for key in sorted(stats.unauthorized_case_counts)
        },
        "max_depth_observed": stats.max_depth_observed,
        "max_fan_out_observed": stats.max_fan_out_observed,
    }
