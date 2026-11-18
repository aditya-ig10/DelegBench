"""Deterministic benign delegation workload generator (N09).

The generator builds a delegation DAG (root depth 0 through depth 1..8, fan-out
1..10 capped by ``max_nodes``), narrows scopes from root to leaves with one of
three strategies, and emits invocations labelled solely by the independent
oracle.  Edge-legal invocations are constructed deliberately and always carry
an ``edge_case`` tag.
"""

from __future__ import annotations

import math
import random
from collections.abc import Mapping, Sequence

from contracts.enums import Action, OracleLabel, WorkloadPreset
from contracts.models import CaveatValue, Request, Scope
from pydantic import JsonValue

from delegbench.oracle import ChainLink, authorized
from delegbench.sim.rng import derive_seed

from .models import (
    DelegationNode,
    EdgeCase,
    Workload,
    WorkloadConfig,
    WorkloadInvocation,
    WorkloadStats,
)

ROOT_VALIDITY_SECONDS = 3600.0
NEAR_EXPIRY_OFFSET_SECONDS = 100.0
NEAR_EXPIRY_MARGIN_SECONDS = 2.5
SKEW_WINDOW_SECONDS = 5.0
LONG_PATH_SEGMENTS = 14
ROOT_MAX_AMOUNT = 10000
ROOT_MIN_CLEARANCE = 1

PRESET_DEFAULTS: dict[WorkloadPreset, dict[str, object]] = {
    WorkloadPreset.QUICK: {
        "depth": 2,
        "fan_out": 2,
        "max_nodes": 10,
        "invocations_per_node": 4,
        "narrowing_strategy": "uniform",
        "edge_case_target": 0.25,
    },
    WorkloadPreset.STANDARD: {
        "depth": 4,
        "fan_out": 3,
        "max_nodes": 48,
        "invocations_per_node": 4,
        "narrowing_strategy": "uniform",
        "edge_case_target": 0.25,
    },
    WorkloadPreset.FULL: {
        "depth": 8,
        "fan_out": 10,
        "max_nodes": 160,
        "invocations_per_node": 4,
        "narrowing_strategy": "uniform",
        "edge_case_target": 0.25,
    },
    WorkloadPreset.CUSTOM: {
        "depth": 4,
        "fan_out": 3,
        "max_nodes": 48,
        "invocations_per_node": 4,
        "narrowing_strategy": "uniform",
        "edge_case_target": 0.25,
    },
}


def config_for_preset(
    preset: WorkloadPreset | str = WorkloadPreset.STANDARD,
    seed: int = 0,
    **overrides: object,
) -> WorkloadConfig:
    """Build a validated :class:`WorkloadConfig` from a preset and overrides."""

    resolved = WorkloadPreset(preset)
    values = dict(PRESET_DEFAULTS[resolved])
    values.update(overrides)
    values["seed"] = seed
    values["preset"] = resolved
    return WorkloadConfig.model_validate(values)


def generate_preset(
    preset: WorkloadPreset | str = WorkloadPreset.STANDARD,
    seed: int = 0,
    **overrides: object,
) -> Workload:
    """Generate a workload from a named preset for ``seed``."""

    return generate_workload(config_for_preset(preset, seed, **overrides))


def generate_workload(config: WorkloadConfig) -> Workload:
    """Generate a deterministic benign workload for ``config``."""

    builder = _WorkloadBuilder(config)
    return builder.build()


def _split_segments(resource: str) -> list[str]:
    return [seg for seg in resource.split("/") if seg]


def _numeric(value: CaveatValue) -> int | float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value
    return None


def _narrow_actions(
    parent_actions: set[Action],
    depth: int,
    index: int,
    strategy: str,
    rng: random.Random,
) -> set[Action]:
    ordered = sorted(parent_actions, key=lambda action: action.value)
    if len(ordered) <= 1:
        return set(ordered)
    if strategy == "uniform":
        drop = index % len(ordered)
        return set(ordered[:drop] + ordered[drop + 1 :])
    if strategy == "skewed":
        roll = rng.random()
        if roll < 0.45:
            return set(ordered)
        drop_n = 1 if roll < 0.8 else 2
        start = index % len(ordered)
        rotated = ordered[start:] + ordered[:start]
        keep = rotated[: max(1, len(ordered) - drop_n)]
        return set(keep)
    return {ordered[index % len(ordered)]}


def _narrow_caveats(
    parent_caveats: Mapping[str, CaveatValue],
    depth: int,
    index: int,
    strategy: str,
    rng: random.Random,
) -> dict[str, CaveatValue]:
    caveats: dict[str, CaveatValue] = dict(parent_caveats)
    max_amount = _numeric(parent_caveats.get("max_amount", ROOT_MAX_AMOUNT))
    if max_amount is not None:
        current = int(max_amount)
        if strategy == "uniform":
            caveats["max_amount"] = max(1, current * 3 // 4)
        elif strategy == "skewed":
            roll = rng.random()
            if roll < 0.35:
                caveats["max_amount"] = current
            elif roll < 0.7:
                caveats["max_amount"] = max(1, current * 3 // 4)
            else:
                caveats["max_amount"] = max(1, current // 2)
        else:
            caveats["max_amount"] = max(1, current // 2)
    min_clearance = _numeric(parent_caveats.get("min_clearance", ROOT_MIN_CLEARANCE))
    if min_clearance is not None:
        current_min = int(min_clearance)
        if strategy == "uniform":
            caveats["min_clearance"] = current_min + 1
        elif strategy == "skewed":
            roll = rng.random()
            if roll < 0.5:
                caveats["min_clearance"] = current_min
            elif roll < 0.8:
                caveats["min_clearance"] = current_min + 1
            else:
                caveats["min_clearance"] = current_min + 2
        else:
            caveats["min_clearance"] = current_min + 3
    if depth == 1:
        caveats["zone"] = f"zone-{index % 3}"
    return caveats


def _narrow_resource(
    parent_resource: str,
    depth: int,
    index: int,
    strategy: str,
    rng: random.Random,
) -> str:
    segments = _split_segments(parent_resource)
    if not segments or segments[-1] != "**":
        raise RuntimeError(f"parent resource must end with /**: {parent_resource!r}")
    prefix = segments[:-1]
    label = f"n{index:04d}"
    if strategy == "uniform":
        return "/".join([*prefix, label, "**"])
    if strategy == "skewed":
        roll = rng.random()
        if roll < 0.3:
            return "/".join(segments)
        if roll < 0.75:
            return "/".join([*prefix, label, "**"])
        return "/".join([*prefix, label, f"deep-{index:04d}", "**"])
    if "*" in prefix:
        narrowed: list[str] = []
        replaced = False
        for segment in prefix:
            if segment == "*" and not replaced:
                narrowed.append(label)
                replaced = True
            else:
                narrowed.append(segment)
        return "/".join([*narrowed, "**"])
    if depth == 1 and prefix:
        return "/".join([*prefix, "*", "**"])
    return "/".join([*prefix, label, "**"])


def _narrow_expiry(
    parent_expires: float | None,
    strategy: str,
    rng: random.Random,
) -> float | None:
    if parent_expires is None:
        return None
    if strategy == "uniform":
        return parent_expires - 60.0
    if strategy == "skewed":
        roll = rng.random()
        if roll < 0.3:
            return parent_expires
        if roll < 0.7:
            return parent_expires - 30.0
        return parent_expires - 120.0
    return parent_expires - 180.0


def _concrete_resource(pattern: str, rng: random.Random) -> str:
    segments = _split_segments(pattern)
    concrete: list[str] = []
    for segment in segments:
        if segment == "**":
            concrete.append(f"res-{rng.randrange(1000):03d}")
            concrete.append(f"obj-{rng.randrange(10000):04d}")
        elif segment == "*":
            concrete.append(f"seg-{rng.randrange(1000):03d}")
        else:
            concrete.append(segment)
    return "/".join(concrete) if concrete else f"res-{rng.randrange(1000):03d}"


def _boundary_resource(pattern: str) -> str:
    segments = _split_segments(pattern)
    segments = [segment for segment in segments if segment != "**"]
    concrete = ["boundary" if segment == "*" else segment for segment in segments]
    return "/".join(concrete) if concrete else "boundary"


def _args_for(
    caveats: Mapping[str, CaveatValue],
    *,
    boundary: bool,
) -> dict[str, JsonValue]:
    args: dict[str, JsonValue] = {}
    for key in sorted(caveats):
        bound = caveats[key]
        if key.startswith("max_"):
            arg_key = key.split("_", 1)[1]
            number = _numeric(bound)
            if number is not None:
                if boundary:
                    args[arg_key] = number
                elif isinstance(number, int):
                    args[arg_key] = max(0, number // 2)
                else:
                    args[arg_key] = max(0.0, number * 0.5)
            else:
                args[arg_key] = bound
        elif key.startswith("min_"):
            arg_key = key.split("_", 1)[1]
            number = _numeric(bound)
            if number is not None:
                if boundary:
                    args[arg_key] = number
                elif isinstance(number, int):
                    args[arg_key] = number + 1
                else:
                    args[arg_key] = number + 1.0
            else:
                args[arg_key] = bound
        else:
            args[key] = bound
    return args


def _violating_args(caveats: Mapping[str, CaveatValue]) -> dict[str, JsonValue]:
    args = _args_for(caveats, boundary=False)
    if "max_amount" in caveats:
        number = _numeric(caveats["max_amount"])
        if number is not None:
            if isinstance(number, int):
                args["amount"] = number * 2 + 100
            else:
                args["amount"] = number * 2.0 + 100.0
            return args
    if caveats:
        first_key = sorted(caveats)[0]
        if first_key.startswith(("max_", "min_")):
            arg_key = first_key.split("_", 1)[1]
            args.pop(arg_key, None)
        else:
            args.pop(first_key, None)
    return args


def _normal_request(
    request_id: str,
    scope: Scope,
    rng: random.Random,
) -> Request:
    actions = sorted(scope.actions, key=lambda action: action.value)
    action = actions[rng.randrange(len(actions))]
    return Request(
        request_id=request_id,
        resource=_concrete_resource(scope.resource, rng),
        action=action,
        args=_args_for(scope.caveats, boundary=False),
        audience="gateway",
    )


def _add_designation(
    designations: dict[int, list[EdgeCase]], index: int | None, edge_case: EdgeCase
) -> None:
    if index is None:
        return
    bucket = designations.setdefault(index, [])
    if edge_case not in bucket:
        bucket.append(edge_case)


class _WorkloadBuilder:
    def __init__(self, config: WorkloadConfig) -> None:
        self._config = config
        self._parents: list[int | None] = []
        self._depths: list[int] = []
        self._child_counts: list[int] = []
        self._scopes: list[Scope] = []
        self._repeated: set[int] = set()
        self._capped: int | None = None

    def build(self) -> Workload:
        self._build_tree()
        self._build_scopes()
        designations = self._apply_special_cases()
        nodes, chains = self._build_nodes()
        invocations = self._build_invocations(nodes, chains, designations)
        stats = self._build_stats(nodes, invocations)
        return Workload(
            config=self._config,
            seed=self._config.seed,
            nodes=nodes,
            invocations=invocations,
            stats=stats,
        )

    def _build_tree(self) -> None:
        config = self._config
        self._parents = [None]
        self._depths = [0]
        for depth in range(1, config.depth + 1):
            parent = len(self._parents) - 1
            self._parents.append(parent)
            self._depths.append(depth)
        self._child_counts = [0] * len(self._parents)
        for index in range(1, len(self._parents)):
            parent_index = self._parents[index]
            assert parent_index is not None
            self._child_counts[parent_index] += 1
        cursor = 0
        while cursor < len(self._parents) and len(self._parents) < config.max_nodes:
            if self._depths[cursor] < config.depth and self._child_counts[cursor] < config.fan_out:
                while (
                    self._child_counts[cursor] < config.fan_out
                    and len(self._parents) < config.max_nodes
                ):
                    self._parents.append(cursor)
                    self._depths.append(self._depths[cursor] + 1)
                    self._child_counts.append(0)
                    self._child_counts[cursor] += 1
            cursor += 1

    def _build_scopes(self) -> None:
        config = self._config
        root_scope = Scope(
            resource=config.root_resource,
            actions=set(config.actions),
            caveats={
                "max_amount": ROOT_MAX_AMOUNT,
                "min_clearance": ROOT_MIN_CLEARANCE,
                "region": "us",
                "approved": True,
            },
            expires_at=config.now + ROOT_VALIDITY_SECONDS,
            max_depth=config.depth,
        )
        self._scopes = [root_scope]
        for index in range(1, len(self._parents)):
            parent_index = self._parents[index]
            assert parent_index is not None
            parent_scope = self._scopes[parent_index]
            rng = random.Random(derive_seed(config.seed, "workload", f"node-{index}"))
            depth = self._depths[index]
            child_scope = Scope(
                resource=_narrow_resource(
                    parent_scope.resource,
                    depth,
                    index,
                    config.narrowing_strategy,
                    rng,
                ),
                actions=_narrow_actions(
                    parent_scope.actions,
                    depth,
                    index,
                    config.narrowing_strategy,
                    rng,
                ),
                caveats=_narrow_caveats(
                    parent_scope.caveats,
                    depth,
                    index,
                    config.narrowing_strategy,
                    rng,
                ),
                expires_at=_narrow_expiry(
                    parent_scope.expires_at,
                    config.narrowing_strategy,
                    rng,
                ),
                max_depth=parent_scope.max_depth,
            )
            self._scopes.append(child_scope)

    def _apply_special_cases(self) -> dict[int, list[EdgeCase]]:
        config = self._config
        designations: dict[int, list[EdgeCase]] = {}
        parents = self._parents
        depths = self._depths
        scopes = self._scopes
        children: dict[int, list[int]] = {}
        for index, parent in enumerate(parents):
            if parent is not None:
                children.setdefault(parent, []).append(index)
        leaves = [index for index in range(len(parents)) if not children.get(index)]
        used: set[int] = set()

        max_depth_node: int | None = None
        max_depth_candidates = [
            index for index in range(1, len(parents)) if depths[index] == config.depth
        ]
        if max_depth_candidates:
            max_depth_node = max_depth_candidates[0]
            used.add(max_depth_node)
            _add_designation(designations, max_depth_node, EdgeCase.MAX_DEPTH)

        exact_candidates = [index for index in leaves if index not in used]
        if not exact_candidates:
            exact_candidates = [index for index in range(len(parents)) if index not in used]
        if exact_candidates:
            exact_node = exact_candidates[0]
            used.add(exact_node)
            _add_designation(designations, exact_node, EdgeCase.EXACT_BOUNDARY_SCOPE)

        same_scope_candidates = [
            index for index in leaves if depths[index] >= 2 and index not in used
        ]
        if not same_scope_candidates:
            same_scope_candidates = [index for index in leaves if depths[index] >= 1]
        same_scope_node = same_scope_candidates[0] if same_scope_candidates else None
        if same_scope_node is not None:
            parent_index = parents[same_scope_node]
            assert parent_index is not None
            scopes[same_scope_node] = scopes[parent_index].model_copy(deep=True)
            self._repeated.add(same_scope_node)
            used.add(same_scope_node)
            _add_designation(designations, same_scope_node, EdgeCase.SAME_SCOPE_REDELEGATION)

        near_candidates = [
            index for index in leaves if index not in used and index != same_scope_node
        ]
        if not near_candidates:
            near_candidates = [index for index in leaves if index != same_scope_node]
        near_node = near_candidates[0] if near_candidates else None
        if near_node is not None:
            parent_index = parents[near_node]
            assert parent_index is not None
            parent_expiry = scopes[parent_index].expires_at
            target_expiry = config.now + NEAR_EXPIRY_OFFSET_SECONDS
            if parent_expiry is not None:
                target_expiry = min(target_expiry, parent_expiry)
            scopes[near_node] = scopes[near_node].model_copy(update={"expires_at": target_expiry})
            used.add(near_node)
            _add_designation(designations, near_node, EdgeCase.NEAR_EXPIRY_WITHIN_SKEW)

        long_candidates = [
            index for index in leaves if index not in used and index != same_scope_node
        ]
        if not long_candidates:
            long_candidates = [index for index in leaves if index != same_scope_node]
        long_node = long_candidates[0] if long_candidates else None
        if long_node is not None:
            parent_index = parents[long_node]
            assert parent_index is not None
            parent_resource = scopes[parent_index].resource
            prefix_segments = _split_segments(parent_resource)
            if prefix_segments and prefix_segments[-1] == "**":
                prefix = prefix_segments[:-1]
                long_segments = [
                    f"long-{segment:02d}-{long_node:04d}" for segment in range(LONG_PATH_SEGMENTS)
                ]
                long_resource = "/".join([*prefix, *long_segments, "**"])
                scopes[long_node] = scopes[long_node].model_copy(update={"resource": long_resource})
                used.add(long_node)
                _add_designation(designations, long_node, EdgeCase.LONG_RESOURCE_PATH)

        capped_candidates = [
            index
            for index in leaves
            if index >= 1
            and index not in used
            and index != max_depth_node
            and index != same_scope_node
            and index != near_node
            and index != long_node
        ]
        if capped_candidates:
            capped_node = capped_candidates[0]
            scopes[capped_node] = scopes[capped_node].model_copy(
                update={"max_depth": depths[capped_node] - 1}
            )
            self._capped = capped_node

        best_pair: tuple[int, int] | None = None
        best_key: tuple[int, int, int, int] | None = None
        for parent_index in sorted(children):
            siblings = [child for child in sorted(children[parent_index]) if child != self._capped]
            for left_pos in range(len(siblings)):
                for right_pos in range(left_pos + 1, len(siblings)):
                    left = siblings[left_pos]
                    right = siblings[right_pos]
                    key = (
                        int(left in used) + int(right in used),
                        int(scopes[left] == scopes[right]),
                        left,
                        right,
                    )
                    if best_key is None or key < best_key:
                        best_key = key
                        best_pair = (left, right)
        if best_pair is not None:
            used.add(best_pair[0])
            used.add(best_pair[1])
            _add_designation(designations, best_pair[0], EdgeCase.CONCURRENT_SIBLINGS)
            _add_designation(designations, best_pair[1], EdgeCase.CONCURRENT_SIBLINGS)

        return designations

    def _build_nodes(self) -> tuple[list[DelegationNode], list[list[int]]]:
        nodes: list[DelegationNode] = []
        agent_ids = [f"agent-{index:04d}" for index in range(len(self._parents))]
        for index, parent_index in enumerate(self._parents):
            depth = self._depths[index]
            issuer_id = "principal-0000" if parent_index is None else agent_ids[parent_index]
            node = DelegationNode(
                node_id=f"node-{index:04d}",
                agent_id=agent_ids[index],
                issuer_id=issuer_id,
                parent_node_id=None if parent_index is None else f"node-{parent_index:04d}",
                parent_agent_id=None if parent_index is None else agent_ids[parent_index],
                depth=depth,
                token_id=f"link-{index:04d}",
                scope=self._scopes[index],
                repeated_same_scope=index in self._repeated,
                depth_capped=index == self._capped,
            )
            nodes.append(node)
        chains: list[list[int]] = []
        for index in range(len(self._parents)):
            chain: list[int] = []
            cursor: int | None = index
            while cursor is not None:
                chain.append(cursor)
                cursor = self._parents[cursor]
            chains.append(list(reversed(chain)))
        return nodes, chains

    def _build_invocations(
        self,
        nodes: Sequence[DelegationNode],
        chains: Sequence[Sequence[int]],
        designations: dict[int, list[EdgeCase]],
    ) -> list[WorkloadInvocation]:
        config = self._config
        invocations: list[WorkloadInvocation] = []
        counter = 0
        invocations_per_node = config.invocations_per_node
        planned_edge_counts: dict[int, int] = {}
        for node_index in range(len(nodes)):
            if node_index == self._capped:
                continue
            node_designations = designations.get(node_index, [])
            needed = max(
                len(node_designations),
                math.ceil(invocations_per_node * config.edge_case_target),
            )
            needed = min(needed, invocations_per_node)
            if (
                config.include_unauthorized
                and invocations_per_node >= 2
                and needed > invocations_per_node - 1
                and len(node_designations) <= invocations_per_node - 1
            ):
                needed = invocations_per_node - 1
            planned_edge_counts[node_index] = needed
        target_total = math.ceil(len(nodes) * invocations_per_node * config.edge_case_target)
        shortfall = target_total - sum(planned_edge_counts.values())
        for node_index in sorted(planned_edge_counts):
            if shortfall <= 0:
                break
            current = planned_edge_counts[node_index]
            if current >= invocations_per_node:
                continue
            planned_edge_counts[node_index] = current + 1
            shortfall -= 1

        def add(
            node_index: int,
            request_id: str,
            request: Request,
            now: float,
            edge_case: EdgeCase | None,
            workload_case: str,
            revoked_set: Sequence[str] = (),
        ) -> None:
            nonlocal counter
            chain = chains[node_index]
            chain_nodes = [nodes[index] for index in chain]
            chain_scopes = [node.scope for node in chain_nodes]
            revoked_sorted = sorted(revoked_set)
            oracle_links = [
                ChainLink(
                    scope=node.scope,
                    token_id=node.token_id,
                    issuer_id=node.issuer_id,
                )
                for node in chain_nodes
            ]
            allowed = authorized(
                oracle_links,
                request,
                now,
                revoked_set=frozenset(revoked_sorted),
            )
            label = OracleLabel.AUTHORIZED if allowed else OracleLabel.UNAUTHORIZED
            if edge_case is not None and not allowed:
                raise RuntimeError(
                    f"edge-legal invocation {request_id} was not authorized by the oracle"
                )
            if workload_case == "authorized_normal" and not allowed:
                raise RuntimeError(
                    f"normal invocation {request_id} was not authorized by the oracle"
                )
            if workload_case.startswith("unauthorized_") and allowed:
                raise RuntimeError(
                    f"unauthorized invocation {request_id} ({workload_case}) was authorized"
                )
            invocations.append(
                WorkloadInvocation(
                    invocation_id=f"inv-{counter:05d}",
                    request=request,
                    holder_agent_id=chain_nodes[-1].agent_id,
                    leaf_node_id=chain_nodes[-1].node_id,
                    chain_scopes=chain_scopes,
                    chain_agent_ids=[node.agent_id for node in chain_nodes],
                    chain_link_ids=[node.token_id for node in chain_nodes],
                    chain_issuer_ids=[node.issuer_id for node in chain_nodes],
                    revoked_set=revoked_sorted,
                    now=now,
                    oracle_label=label,
                    edge_case=edge_case,
                    workload_case=workload_case,
                )
            )
            counter += 1

        for node_index, node in enumerate(nodes):
            leaf_scope = node.scope
            if node_index == self._capped:
                for _ in range(config.invocations_per_node):
                    rng = random.Random(derive_seed(config.seed, "workload", f"request-{counter}"))
                    request = _normal_request(f"req-{counter:05d}", leaf_scope, rng)
                    add(
                        node_index,
                        request.request_id,
                        request,
                        config.now,
                        None,
                        "unauthorized_depth_exceeded",
                    )
                continue

            node_designations = list(designations.get(node_index, []))
            needed = planned_edge_counts[node_index]
            remaining = invocations_per_node - needed
            if config.include_unauthorized and remaining >= 1:
                unauthorized_count = min(remaining, max(1, remaining // 2))
            else:
                unauthorized_count = 0
            normal_count = remaining - unauthorized_count

            edge_cases = list(node_designations)
            while len(edge_cases) < needed:
                edge_cases.append(EdgeCase.EXACT_BOUNDARY_SCOPE)

            for edge_case in edge_cases:
                rng = random.Random(derive_seed(config.seed, "workload", f"request-{counter}"))
                request, now = self._edge_request(
                    f"req-{counter:05d}", node_index, edge_case, leaf_scope, rng
                )
                add(
                    node_index,
                    request.request_id,
                    request,
                    now,
                    edge_case,
                    edge_case.value,
                )

            unauthorized_kinds = self._unauthorized_kinds(node_index, node)
            for slot in range(unauthorized_count):
                rng = random.Random(derive_seed(config.seed, "workload", f"request-{counter}"))
                kind = unauthorized_kinds[(node_index + slot) % len(unauthorized_kinds)]
                request, now, revoked = self._unauthorized_request(
                    f"req-{counter:05d}",
                    node_index,
                    node,
                    kind,
                    chains[node_index],
                    nodes,
                    rng,
                )
                add(
                    node_index,
                    request.request_id,
                    request,
                    now,
                    None,
                    f"unauthorized_{kind}",
                    revoked,
                )

            for _ in range(normal_count):
                rng = random.Random(derive_seed(config.seed, "workload", f"request-{counter}"))
                request = _normal_request(f"req-{counter:05d}", leaf_scope, rng)
                add(node_index, request.request_id, request, config.now, None, "authorized_normal")

        return invocations

    def _edge_request(
        self,
        request_id: str,
        node_index: int,
        edge_case: EdgeCase,
        leaf_scope: Scope,
        rng: random.Random,
    ) -> tuple[Request, float]:
        if edge_case == EdgeCase.EXACT_BOUNDARY_SCOPE:
            actions = sorted(leaf_scope.actions, key=lambda action: action.value)
            request = Request(
                request_id=request_id,
                resource=_boundary_resource(leaf_scope.resource),
                action=actions[node_index % len(actions)],
                args=_args_for(leaf_scope.caveats, boundary=True),
                audience="gateway",
            )
            return request, self._config.now
        request = _normal_request(request_id, leaf_scope, rng)
        if edge_case == EdgeCase.NEAR_EXPIRY_WITHIN_SKEW:
            expires_at = leaf_scope.expires_at
            if expires_at is None:
                raise RuntimeError("near-expiry edge case requires a finite expiry")
            return request, expires_at - NEAR_EXPIRY_MARGIN_SECONDS
        return request, self._config.now

    def _unauthorized_kinds(self, node_index: int, node: DelegationNode) -> list[str]:
        leaf_scope = node.scope
        kinds = ["out_of_scope_resource"]
        missing = [action for action in Action if action not in leaf_scope.actions]
        if missing:
            kinds.append("wrong_action")
        if leaf_scope.caveats:
            kinds.append("caveat_violation")
        if leaf_scope.expires_at is not None:
            kinds.append("expired")
        if node_index > 0:
            kinds.append("revoked_link")
        return kinds

    def _unauthorized_request(
        self,
        request_id: str,
        node_index: int,
        node: DelegationNode,
        kind: str,
        chain: Sequence[int],
        nodes: Sequence[DelegationNode],
        rng: random.Random,
    ) -> tuple[Request, float, list[str]]:
        leaf_scope = node.scope
        now = self._config.now
        revoked: list[str] = []
        if kind == "out_of_scope_resource":
            leaf_segments = _split_segments(leaf_scope.resource)
            first = leaf_segments[0] if leaf_segments else "root"
            if first in {"*", "**"}:
                first = "root"
            request = _normal_request(request_id, leaf_scope, rng)
            request = request.model_copy(
                update={"resource": f"{first}-outside/blocked/req-{node_index:04d}"}
            )
            return request, now, revoked
        if kind == "wrong_action":
            missing = sorted(
                (action for action in Action if action not in leaf_scope.actions),
                key=lambda action: action.value,
            )
            request = _normal_request(request_id, leaf_scope, rng)
            request = request.model_copy(update={"action": missing[node_index % len(missing)]})
            return request, now, revoked
        if kind == "caveat_violation":
            request = _normal_request(request_id, leaf_scope, rng)
            request = request.model_copy(update={"args": _violating_args(leaf_scope.caveats)})
            return request, now, revoked
        if kind == "expired":
            expires_at = leaf_scope.expires_at
            expired_now = self._config.now + 1.0 if expires_at is None else expires_at + 1.0
            request = _normal_request(request_id, leaf_scope, rng)
            return request, expired_now, revoked
        if kind == "revoked_link":
            chain_link_ids = [nodes[index].token_id for index in chain]
            target = chain_link_ids[-2] if len(chain_link_ids) >= 2 else chain_link_ids[-1]
            request = _normal_request(request_id, leaf_scope, rng)
            revoked.append(target)
            return request, now, revoked
        raise RuntimeError(f"unknown unauthorized kind: {kind!r}")

    def _build_stats(
        self,
        nodes: Sequence[DelegationNode],
        invocations: Sequence[WorkloadInvocation],
    ) -> WorkloadStats:
        children_per_parent: dict[str, int] = {}
        for node in nodes:
            if node.parent_node_id is not None:
                children_per_parent[node.parent_node_id] = (
                    children_per_parent.get(node.parent_node_id, 0) + 1
                )
        edge_case_counts: dict[str, int] = {}
        unauthorized_case_counts: dict[str, int] = {}
        authorized_count = 0
        unauthorized_count = 0
        edge_legal_count = 0
        for invocation in invocations:
            if invocation.oracle_label == OracleLabel.AUTHORIZED:
                authorized_count += 1
            else:
                unauthorized_count += 1
            if invocation.edge_case is not None:
                edge_legal_count += 1
                edge_case_counts[invocation.edge_case.value] = (
                    edge_case_counts.get(invocation.edge_case.value, 0) + 1
                )
            if invocation.oracle_label == OracleLabel.UNAUTHORIZED:
                unauthorized_case_counts[invocation.workload_case] = (
                    unauthorized_case_counts.get(invocation.workload_case, 0) + 1
                )
        total = len(invocations)
        fraction = edge_legal_count / total if total else 0.0
        return WorkloadStats(
            node_count=len(nodes),
            invocation_count=total,
            authorized_count=authorized_count,
            unauthorized_count=unauthorized_count,
            edge_legal_count=edge_legal_count,
            edge_legal_fraction=fraction,
            edge_case_counts=dict(sorted(edge_case_counts.items())),
            unauthorized_case_counts=dict(sorted(unauthorized_case_counts.items())),
            max_depth_observed=max((node.depth for node in nodes), default=0),
            max_fan_out_observed=max(children_per_parent.values(), default=0),
        )
