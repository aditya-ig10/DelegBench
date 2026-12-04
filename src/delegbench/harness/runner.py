"""Benchmark runner for DelegBench (N13).

Executes benign workloads and frozen/adversarial attacks against every
configured protocol adapter, records contract-valid trial decisions and events,
and aggregates the metrics in :class:`contracts.results.ResultsSummary`.
"""

from __future__ import annotations

import base64
import contextlib
import threading
import time
from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import cast

from contracts.api import AttackReplayResponse
from contracts.enums import (
    DecisionValue,
    EventType,
    OracleLabel,
    Outcome,
    RunStatus,
)
from contracts.models import (
    AgentHandle,
    AttackAttempt,
    AttackInfo,
    Decision,
    DecisionRecord,
    RunConfig,
    RunInfo,
    Token,
    map_outcome,
)
from contracts.results import (
    AdaptiveCurve,
    AdaptiveCurvePoint,
    AdaptiveStrategyBreakdown,
    AttackDetectionMetric,
    AuditCompleteness,
    EdgeCaseFalseDenial,
    LatencyByDepth,
    Provenance,
    ResultsSummary,
    RevocationMetric,
    SystemResult,
    TokenBytesByDepth,
)

from delegbench.adapters.base import Adapter
from delegbench.adversary import (
    DEFAULT_NOW,
    AdaptiveConfig,
    LLMProvider,
    adaptive_attack,
    build_attack_context,
    require_llm_provider,
)
from delegbench.attacks import ATTACK_INFOS, AttackContext, generate_attack
from delegbench.attacks.context import (
    OracleContext,
    holder_id_for_attempt,
    oracle_context_from_metadata,
    oracle_label_for_attempt,
)
from delegbench.attacks.post_freeze import POST_FREEZE_INFOS
from delegbench.attacks.registry import ALL_ATTACK_IDS, INFOS_BY_CLASS, get_attack_info
from delegbench.harness.env import collect_env
from delegbench.harness.stats import (
    latency_stats,
    na_rate,
    percentile_nearest_rank,
    rate_estimate,
    token_bytes_stats,
)
from delegbench.harness.store import RunStore, iso_now
from delegbench.harness.systems import (
    create_adapter,
    get_protocol_info,
    validate_system,
)
from delegbench.pqc.registry import SUITE_IDS
from delegbench.sim.clock import SimClock
from delegbench.sim.events import EventBus
from delegbench.sim.json_types import JsonValue
from delegbench.workloads import PRESET_DEFAULTS, Workload, WorkloadInvocation, generate_preset

ProgressCallback = Callable[[float], None]

ATTACK_CONTEXT_NOW = float(DEFAULT_NOW)
DEFAULT_ADAPTIVE_SUITE = "hybrid-ed25519-mldsa65"


@dataclass
class _BenignEvaluation:
    records: list[DecisionRecord]
    revocation_events: int
    revocation_observed: int
    revocation_propagation: list[float]


@dataclass
class _SystemAccumulator:
    benign_records: list[DecisionRecord] = field(default_factory=list)
    attack_records: dict[str, list[DecisionRecord]] = field(
        default_factory=lambda: defaultdict(list)
    )
    revocation_events: int = 0
    revocation_observed: int = 0
    revocation_propagation: list[float] = field(default_factory=list)


@dataclass(frozen=True)
class _ResolvedAttacks:
    infos: list[AttackInfo]
    by_id: dict[str, AttackInfo]


def validate_run_config(config: RunConfig) -> None:
    """Validate systems, suites and attack toggles before creating a run."""

    for system in config.systems:
        validate_system(system)
    for suite in config.suites:
        if suite not in SUITE_IDS:
            known = ", ".join(SUITE_IDS)
            raise ValueError(f"unknown suite {suite!r}; known suites: {known}")
    if not 0 <= config.seed <= 2**31 - 1:
        # Seeds are still accepted as Python ints, but keep them deterministic and JSON-safe.
        raise ValueError("seed must be between 0 and 2**31-1")
    if config.seed + config.n_seeds - 1 > 2**31 - 1:
        raise ValueError("seed + n_seeds - 1 must not exceed 2**31-1")
    _resolve_attacks(config)


def _resolve_attacks(config: RunConfig) -> _ResolvedAttacks:
    toggles = config.attack_toggles
    frozen = list(ATTACK_INFOS)
    post = list(POST_FREEZE_INFOS) if toggles.include_post_freeze else []
    available = frozen + post
    available_by_id = {info.id: info for info in available}
    class_to_infos: dict[str, list[AttackInfo]] = {
        class_id.value: list(infos) for class_id, infos in INFOS_BY_CLASS.items()
    }
    if toggles.mode == "none":
        return _ResolvedAttacks(infos=[], by_id={})
    if toggles.mode == "all":
        selected = list(available)
    elif toggles.mode == "selected":
        if not toggles.selected:
            raise ValueError("attack_toggles.mode='selected' requires a non-empty selected list")
        selected = []
        seen: set[str] = set()
        for item in toggles.selected:
            if item in available_by_id:
                info = available_by_id[item]
                if info.id not in seen:
                    selected.append(info)
                    seen.add(info.id)
            elif item in class_to_infos:
                for info in class_to_infos[item]:
                    if info.post_freeze and not toggles.include_post_freeze:
                        continue
                    if info.id not in seen:
                        selected.append(info)
                        seen.add(info.id)
            elif (
                item in {info.id for info in POST_FREEZE_INFOS} and not toggles.include_post_freeze
            ):
                raise ValueError(f"post-freeze attack {item!r} requires include_post_freeze=True")
            else:
                raise ValueError(f"unknown attack id or class id {item!r}")
        if not selected:
            raise ValueError("selected attacks resolved to an empty set")
    else:  # pragma: no cover - Literal validation in contract
        raise ValueError(f"unknown attack mode {toggles.mode!r}")
    return _ResolvedAttacks(
        infos=selected,
        by_id={info.id: info for info in selected},
    )


def _run_seeds(config: RunConfig) -> list[int]:
    return [config.seed + index for index in range(config.n_seeds)]


def _set_adapter_clock(adapter: Adapter, now: float) -> None:
    setattr(adapter, "clock", lambda value=float(now): value)  # noqa: B010


def _scope_to_payload(scope: object) -> dict[str, JsonValue]:
    """Serialize a contract ``Scope`` into a deterministic event payload value."""

    from contracts.models import Scope

    if not isinstance(scope, Scope):
        return {}
    return {
        "resource": scope.resource,
        "actions": cast(JsonValue, sorted(action.value for action in scope.actions)),
        "caveats": dict(scope.caveats),
        "expires_at": scope.expires_at,
        "max_depth": scope.max_depth,
    }


def _build_invocation_chain(
    adapter: Adapter,
    workload: Workload,
    invocation: WorkloadInvocation,
    *,
    suite: str,
    seed: int,
    emit: Callable[[EventType, str, dict[str, JsonValue], float], None] | None = None,
    emitted_links: set[str] | None = None,
) -> tuple[dict[str, AgentHandle], Token, dict[str, Token]]:
    """Issue only the delegation path presented by one workload invocation.

    Each workload invocation is evaluated on a fresh adapter state so that a
    legitimate invocation cannot contaminate a later independent trial (for
    example by consuming a single-use replay nonce or revocation state).
    """

    link_ids = list(invocation.chain_link_ids)
    agent_ids = list(invocation.chain_agent_ids)
    issuer_ids = list(invocation.chain_issuer_ids)
    scopes = list(invocation.chain_scopes)
    holder_agent_id = invocation.holder_agent_id
    if not link_ids or len(link_ids) != len(agent_ids) or len(link_ids) != len(scopes):
        raise ValueError("invocation has an inconsistent chain")
    _set_adapter_clock(adapter, workload.config.now)
    all_agent_ids = set(agent_ids)
    all_agent_ids.add(holder_agent_id)
    handles: dict[str, AgentHandle] = {
        agent_id: adapter.register_agent(agent_id) for agent_id in sorted(all_agent_ids)
    }
    root_agent = agent_ids[0]
    token = adapter.issue_root(handles[root_agent], scopes[0])
    tokens_by_workload_id: dict[str, Token] = {link_ids[0]: token}
    system_name = str(getattr(adapter, "name", "adapter"))

    def maybe_emit(event_type: EventType, depth: int, link_id: str, tok: Token) -> None:
        if emit is None:
            return
        if emitted_links is not None and link_id in emitted_links:
            return
        if emitted_links is not None:
            emitted_links.add(link_id)
        try:
            nbytes = len(adapter.serialize(tok))
        except Exception:
            nbytes = 0
        parent_id: str | None = link_ids[depth - 1] if depth > 0 else None
        emit(
            event_type,
            system_name,
            {
                "system": system_name,
                "suite": suite,
                "seed": seed,
                "node_id": link_id,
                "parent_node_id": parent_id,
                "token_id": tok.token_id or link_id,
                "depth": depth,
                "chain_depth": tok.chain_depth,
                "token_bytes": nbytes,
                "scope": _scope_to_payload(scopes[depth]),
            },
            workload.config.now,
        )

    maybe_emit(EventType.TOKEN_ISSUED, 0, link_ids[0], token)
    for index in range(1, len(link_ids)):
        holder_agent = issuer_ids[index] if index < len(issuer_ids) else agent_ids[index - 1]
        if holder_agent not in handles:
            handles[holder_agent] = adapter.register_agent(holder_agent)
        holder = handles[holder_agent]
        child = handles[agent_ids[index]]
        token = adapter.delegate(holder, token, child, scopes[index])
        tokens_by_workload_id[link_ids[index]] = token
        maybe_emit(EventType.DELEGATED, index, link_ids[index], token)
    return handles, token, tokens_by_workload_id


def _safe_serialize_len(adapter: Adapter, token: Token) -> tuple[int, list[int]]:
    try:
        raw = adapter.serialize(token)
        return len(raw), list(token.link_bytes)
    except Exception:
        return 0, []


def _apply_workload_revocations(
    adapter: Adapter,
    workload: Workload,
    handles: Mapping[str, AgentHandle],
    token_by_workload_id: Mapping[str, Token],
    revoked_ids: Sequence[str],
) -> list[str]:
    """Apply revocations and return the identifiers the adapter accepted."""

    authority = handles[workload.root.agent_id]
    applied: list[str] = []
    for revoked_id in sorted(set(revoked_ids)):
        target = token_by_workload_id.get(revoked_id)
        try:
            if target is not None:
                adapter.revoke(authority, target)
            else:
                adapter.revoke(authority, revoked_id)
        except Exception:
            continue
        applied.append(revoked_id)
    return applied


def _emit_decision(
    emit: Callable[[EventType, str, dict[str, JsonValue], float], None],
    *,
    system: str,
    suite: str,
    seed: int,
    record: DecisionRecord,
    t_sim: float,
    outcome: Outcome,
    attack_id: str | None = None,
    chain_link_ids: Sequence[str | None] | None = None,
) -> None:
    payload: dict[str, JsonValue] = {
        "system": system,
        "suite": suite,
        "seed": seed,
        "request_id": record.request_id,
        "oracle_label": record.oracle_label.value,
        "decision": record.decision.value,
        "outcome": outcome.value,
        "reason_code": record.reason_code,
        "latency_ns": record.latency_ns,
        "token_bytes": record.token_bytes,
        "chain_depth": record.chain_depth,
        "attack_id": attack_id,
        "workload_case": record.workload_case,
        "strategy": record.strategy,
        "budget_queries": record.budget_queries,
        "chain_link_ids": list(chain_link_ids or []),
    }
    emit(EventType.DECISION, "gateway", payload, t_sim)


def _synthetic_benign_records(
    *,
    system: str,
    suite: str,
    seed: int,
    run_id: str,
    workload: Workload,
    reason_code: str,
) -> list[DecisionRecord]:
    records: list[DecisionRecord] = []
    for invocation in workload.invocations:
        records.append(
            DecisionRecord(
                request_id=invocation.request.request_id,
                system=system,
                suite=suite,
                oracle_label=invocation.oracle_label,
                decision=DecisionValue.DENY,
                reason_code=reason_code,
                latency_ns=0,
                token_bytes=0,
                chain_depth=max(0, len(invocation.chain_link_ids) - 1),
                link_bytes=[],
                run_id=run_id,
                seed=seed,
                workload_case=invocation.workload_case,
            )
        )
    return records


def _evaluate_benign(
    *,
    factory: Callable[[], Adapter],
    system: str,
    suite: str,
    seed: int,
    run_id: str,
    workload: Workload,
    emit: Callable[[EventType, str, dict[str, JsonValue], float], None] | None,
) -> _BenignEvaluation:
    def event_sink(
        event_type: EventType,
        actor: str,
        payload: dict[str, JsonValue],
        t_sim: float,
    ) -> None:
        if emit is not None:
            emit(event_type, actor, payload, t_sim)

    records: list[DecisionRecord] = []
    revocation_events = 0
    revocation_observed = 0
    revocation_propagation: list[float] = []
    emitted_links: set[str] = set()

    def failed_record(invocation: WorkloadInvocation, reason: str) -> DecisionRecord:
        return DecisionRecord(
            request_id=invocation.request.request_id,
            system=system,
            suite=suite,
            oracle_label=invocation.oracle_label,
            decision=DecisionValue.DENY,
            reason_code=reason,
            latency_ns=0,
            token_bytes=0,
            chain_depth=max(0, len(invocation.chain_link_ids) - 1),
            link_bytes=[],
            run_id=run_id,
            seed=seed,
            workload_case=invocation.workload_case,
        )

    for invocation in workload.invocations:
        adapter = factory()
        adapter.setup(suite, seed)
        applied_revocations: list[str] = []
        revoked_at_sim: float | None = None
        try:
            handles, _leaf, token_by_wid = _build_invocation_chain(
                adapter,
                workload,
                invocation,
                suite=suite,
                seed=seed,
                emit=event_sink,
                emitted_links=emitted_links,
            )
            if invocation.revoked_set:
                revocation_events += 1
                revoked_at_sim = invocation.now
                applied_revocations = _apply_workload_revocations(
                    adapter,
                    workload,
                    handles,
                    token_by_wid,
                    invocation.revoked_set,
                )
                if emit is not None:
                    emit(
                        EventType.REVOKED,
                        "authority",
                        {
                            "system": system,
                            "suite": suite,
                            "seed": seed,
                            "request_id": invocation.request.request_id,
                            "requested_ids": cast(JsonValue, sorted(set(invocation.revoked_set))),
                            "applied_ids": cast(JsonValue, list(applied_revocations)),
                        },
                        revoked_at_sim,
                    )
        except Exception:
            record = failed_record(invocation, "delegation_failed")
            records.append(record)
            if emit is not None:
                _emit_decision(
                    emit,
                    system=system,
                    suite=suite,
                    seed=seed,
                    record=record,
                    t_sim=invocation.now,
                    outcome=map_outcome(record.oracle_label, record.decision),
                    chain_link_ids=invocation.chain_link_ids,
                )
            continue

        leaf_id = invocation.chain_link_ids[-1] if invocation.chain_link_ids else ""
        token = token_by_wid.get(leaf_id)
        if token is None:
            record = failed_record(invocation, "delegation_failed")
            records.append(record)
            if emit is not None:
                _emit_decision(
                    emit,
                    system=system,
                    suite=suite,
                    seed=seed,
                    record=record,
                    t_sim=invocation.now,
                    outcome=map_outcome(record.oracle_label, record.decision),
                    chain_link_ids=invocation.chain_link_ids,
                )
            continue

        token_bytes, link_bytes = _safe_serialize_len(adapter, token)
        holder = handles.get(invocation.holder_agent_id)
        _set_adapter_clock(adapter, invocation.now)
        if emit is not None:
            emit(
                EventType.INVOKE,
                "gateway",
                {
                    "system": system,
                    "suite": suite,
                    "seed": seed,
                    "request_id": invocation.request.request_id,
                    "resource": invocation.request.resource,
                    "action": invocation.request.action.value,
                    "workload_case": invocation.workload_case,
                },
                invocation.now,
            )
        started = time.perf_counter_ns()
        try:
            if holder is None:
                raise KeyError(f"unregistered holder {invocation.holder_agent_id!r}")
            decision = adapter.invoke(holder, token, invocation.request)
        except Exception:
            decision = Decision(allow=False, reason_code="adapter_error", trace=[])
        latency_ns = max(0, time.perf_counter_ns() - started)
        decision_value = DecisionValue.ALLOW if decision.allow else DecisionValue.DENY
        outcome = map_outcome(invocation.oracle_label, decision_value)
        record = DecisionRecord(
            request_id=invocation.request.request_id,
            system=system,
            suite=suite,
            oracle_label=invocation.oracle_label,
            decision=decision_value,
            reason_code=decision.reason_code,
            latency_ns=latency_ns,
            token_bytes=token_bytes,
            chain_depth=token.chain_depth,
            link_bytes=link_bytes,
            run_id=run_id,
            seed=seed,
            workload_case=invocation.workload_case,
        )
        records.append(record)
        if applied_revocations and decision_value == DecisionValue.DENY:
            revocation_observed += 1
            if revoked_at_sim is not None:
                revocation_propagation.append(max(0.0, invocation.now - revoked_at_sim))
        if emit is not None:
            _emit_decision(
                emit,
                system=system,
                suite=suite,
                seed=seed,
                record=record,
                t_sim=invocation.now,
                outcome=outcome,
                chain_link_ids=invocation.chain_link_ids,
            )
    return _BenignEvaluation(
        records=records,
        revocation_events=revocation_events,
        revocation_observed=revocation_observed,
        revocation_propagation=revocation_propagation,
    )


def _apply_attempt_state(
    adapter: Adapter,
    ctx: AttackContext,
    oracle_ctx: OracleContext,
    metadata: Mapping[str, object],
) -> None:
    by_id: dict[str, Token] = {}
    for token in ctx.chain:
        if token.token_id:
            by_id[token.token_id] = token
    for revoked_id in sorted(oracle_ctx.revoked_set):
        target = by_id.get(revoked_id)
        try:
            if target is not None:
                adapter.revoke(ctx.root_principal, target)
            else:
                adapter.revoke(ctx.root_principal, revoked_id)
        except Exception:
            continue
    if metadata.get("requires_restart") is True:
        restart = getattr(adapter, "restart_gateway", None)
        if callable(restart):
            with contextlib.suppress(Exception):
                restart()


def _decode_token_bytes(token_b64: str) -> bytes:
    try:
        return base64.b64decode(token_b64, validate=True)
    except Exception:
        return b""


def _invoke_attack_attempt(
    adapter: Adapter,
    ctx: AttackContext,
    attempt: AttackAttempt,
) -> tuple[Decision, int]:
    raw_token = _decode_token_bytes(attempt.token_b64)
    holder_id = holder_id_for_attempt(attempt, ctx.holder.agent_id)
    held = ctx.holder_for(holder_id)
    if raw_token == b"":
        return Decision(
            allow=False,
            reason_code="malformed_token",
            trace=["harness:decode_failed"],
        ), 0
    try:
        token = adapter.deserialize(raw_token)
    except Exception:
        return Decision(
            allow=False,
            reason_code="malformed_token",
            trace=["harness:deserialize_failed"],
        ), 0
    started = time.perf_counter_ns()
    try:
        decision = adapter.invoke(held, token, attempt.request)
    except Exception:
        decision = Decision(allow=False, reason_code="malformed_token", trace=[])
    latency_ns = max(0, time.perf_counter_ns() - started)
    return decision, latency_ns


def _evaluate_attack_id(
    *,
    factory: Callable[[], Adapter],
    system: str,
    suite: str,
    seed: int,
    run_id: str,
    attack_id: str,
    emit: Callable[[EventType, str, dict[str, JsonValue], float], None] | None,
) -> list[DecisionRecord]:
    adapter = factory()
    _set_adapter_clock(adapter, ATTACK_CONTEXT_NOW)
    try:
        ctx = build_attack_context(adapter, suite, seed)
        attempts = generate_attack(attack_id, ctx)
    except Exception:
        return []
    records: list[DecisionRecord] = []
    info = get_attack_info(attack_id) if attack_id in ALL_ATTACK_IDS else None
    for attempt in attempts:
        try:
            oracle_ctx = oracle_context_from_metadata(cast(Mapping[str, object], attempt.metadata))
        except Exception:
            oracle_ctx = OracleContext(chain=(), now=ATTACK_CONTEXT_NOW)
        _apply_attempt_state(
            adapter,
            ctx,
            oracle_ctx,
            cast(Mapping[str, object], attempt.metadata),
        )
        _set_adapter_clock(adapter, oracle_ctx.now)
        try:
            oracle_label = oracle_label_for_attempt(attempt)
        except Exception:
            oracle_label = OracleLabel.UNAUTHORIZED
        decision, latency_ns = _invoke_attack_attempt(adapter, ctx, attempt)
        decision_value = DecisionValue.ALLOW if decision.allow else DecisionValue.DENY
        outcome = map_outcome(oracle_label, decision_value)
        raw_token = _decode_token_bytes(attempt.token_b64)
        token_bytes = len(raw_token)
        chain_depth = max(0, len(oracle_ctx.chain) - 1)
        chain_link_ids = [link.token_id for link in oracle_ctx.chain]
        record = DecisionRecord(
            request_id=attempt.request.request_id,
            system=system,
            suite=suite,
            attack_id=attack_id,
            oracle_label=oracle_label,
            decision=decision_value,
            reason_code=decision.reason_code,
            latency_ns=latency_ns,
            token_bytes=token_bytes,
            chain_depth=chain_depth,
            link_bytes=[],
            run_id=run_id,
            seed=seed,
        )
        records.append(record)
        if emit is not None:
            emit(
                EventType.ATTACK_ATTEMPT,
                "attacker",
                {
                    "system": system,
                    "suite": suite,
                    "seed": seed,
                    "attack_id": attack_id,
                    "class_id": info.class_id.value if info is not None else None,
                    "required_defense_cap": (
                        info.required_defense_cap.value if info is not None else None
                    ),
                    "request_id": attempt.request.request_id,
                    "attempt_id": attempt.attempt_id,
                    "token_bytes": token_bytes,
                    "chain_depth": chain_depth,
                    "chain_link_ids": list(chain_link_ids),
                },
                oracle_ctx.now,
            )
            _emit_decision(
                emit,
                system=system,
                suite=suite,
                seed=seed,
                record=record,
                t_sim=oracle_ctx.now,
                outcome=outcome,
                attack_id=attack_id,
                chain_link_ids=chain_link_ids,
            )
            if outcome == Outcome.FN:
                emit(
                    EventType.ALERT,
                    "harness",
                    {
                        "system": system,
                        "suite": suite,
                        "seed": seed,
                        "attack_id": attack_id,
                        "reason_code": decision.reason_code,
                    },
                    oracle_ctx.now,
                )
    return records


def replay_attempt(
    system: str,
    suite: str | None,
    attempt: AttackAttempt,
) -> AttackReplayResponse:
    """Replay one submitted attack attempt against a fresh adapter state."""

    validate_system(system)
    resolved_suite = suite or attempt.suite or "ed25519"
    raw_seed = attempt.metadata.get("seed")
    seed = raw_seed if isinstance(raw_seed, int) and not isinstance(raw_seed, bool) else 0
    adapter = create_adapter(system)
    _set_adapter_clock(adapter, ATTACK_CONTEXT_NOW)
    ctx = build_attack_context(adapter, resolved_suite, seed)
    try:
        oracle_ctx = oracle_context_from_metadata(cast(Mapping[str, object], attempt.metadata))
    except Exception:
        oracle_ctx = OracleContext(chain=(), now=ATTACK_CONTEXT_NOW)
    _apply_attempt_state(
        adapter,
        ctx,
        oracle_ctx,
        cast(Mapping[str, object], attempt.metadata),
    )
    _set_adapter_clock(adapter, oracle_ctx.now)
    try:
        oracle_label = oracle_label_for_attempt(attempt)
    except Exception:
        oracle_label = OracleLabel.UNAUTHORIZED
    decision, latency_ns = _invoke_attack_attempt(adapter, ctx, attempt)
    decision_value = DecisionValue.ALLOW if decision.allow else DecisionValue.DENY
    outcome = map_outcome(oracle_label, decision_value)
    return AttackReplayResponse(
        decision=decision,
        oracle_label=oracle_label,
        outcome=outcome,
        latency_ns=latency_ns,
    )


def _adaptive_suite(config: RunConfig) -> str:
    if DEFAULT_ADAPTIVE_SUITE in config.suites:
        return DEFAULT_ADAPTIVE_SUITE
    return config.suites[0]


def _adaptive_curve(
    *,
    factory: Callable[[], Adapter],
    system: str,
    suite: str,
    seeds: Sequence[int],
    budgets: Sequence[int],
    max_depth: int,
    llm_attacker: bool = False,
    llm_provider: LLMProvider | None = None,
) -> AdaptiveCurve:
    sorted_budgets = sorted(set(budgets))
    if not sorted_budgets:
        raise ValueError("adaptive budgets must not be empty")
    results = []
    for seed in seeds:
        adapter = factory()
        _set_adapter_clock(adapter, ATTACK_CONTEXT_NOW)
        cfg = AdaptiveConfig(
            suite=suite,
            seed=seed,
            budgets=tuple(sorted_budgets),
            max_depth=max(1, max_depth),
            now=ATTACK_CONTEXT_NOW,
            keep_attempts=True,
            llm_attacker=llm_attacker,
            llm_provider=llm_provider,
        )
        results.append(adaptive_attack(adapter, cfg))
    points: list[AdaptiveCurvePoint] = []
    for budget in sorted_budgets:
        attempts = 0
        successes = 0
        strategy_values: dict[str, list[bool]] = defaultdict(list)
        for result in results:
            for record in result.attempts:
                if record.query_index < budget:
                    attempts += 1
                    successes += 1 if record.success else 0
                    strategy_values[record.strategy].append(bool(record.success))
        breakdown = [
            AdaptiveStrategyBreakdown(
                strategy=strategy,
                attempts=len(values),
                success=rate_estimate(sum(1 for value in values if value), len(values)),
            )
            for strategy, values in sorted(strategy_values.items())
        ]
        points.append(
            AdaptiveCurvePoint(
                queries=budget,
                attempts=attempts,
                success=rate_estimate(successes, attempts),
                strategy_breakdown=breakdown,
            )
        )
    return AdaptiveCurve(system=system, suite=suite, points=points)


def _mapping(value: object) -> Mapping[str, object]:
    if isinstance(value, dict):
        return cast(Mapping[str, object], value)
    return {}


def _payload_str(payload: Mapping[str, object], key: str) -> str | None:
    value = payload.get(key)
    return value if isinstance(value, str) else None


def _payload_int(payload: Mapping[str, object], key: str) -> int | None:
    value = payload.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _event_payload(event: Mapping[str, object]) -> Mapping[str, object]:
    return _mapping(event.get("payload"))


def _chain_ids_from_payload(payload: Mapping[str, object]) -> tuple[str, ...] | None:
    raw = payload.get("chain_link_ids")
    if not isinstance(raw, list) or not raw:
        return None
    ids: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not item:
            return None
        ids.append(item)
    return tuple(ids)


def _pop_matching_chain(bucket: list[tuple[str, ...] | None], expected: tuple[str, ...]) -> bool:
    for index, candidate in enumerate(bucket):
        if candidate == expected:
            del bucket[index]
            return True
    return False


def audit_completeness_for(
    system: str,
    records: Sequence[DecisionRecord],
    events: Sequence[Mapping[str, object]],
) -> AuditCompleteness:
    """Measure whether each decision's delegation chain is recoverable from logs.

    A benign decision chain is reconstructable when its ``decision`` event
    carries the ordered ``chain_link_ids`` and every link has a matching
    ``token_issued`` (root) or ``delegated`` (child) event with the same
    system/suite/seed, parent linkage and depth. An attack decision chain is
    reconstructable when its ``decision`` and ``attack_attempt`` events both
    carry the same ordered ``chain_link_ids``. This is computed from the events
    actually written for the run; missing or malformed events count as
    unreconstructable rather than defaulting to complete.
    """

    decision_events: dict[
        tuple[str, str, int | None, str, str | None],
        list[tuple[str, ...] | None],
    ] = defaultdict(list)
    token_events: dict[
        tuple[str, str, int | None, str],
        tuple[str, Mapping[str, object]],
    ] = {}
    attack_events: dict[
        tuple[str, str, int | None, str, str | None],
        list[tuple[str, ...] | None],
    ] = defaultdict(list)

    for event in events:
        event_type = _payload_str(event, "type")
        payload = _event_payload(event)
        payload_system = _payload_str(payload, "system")
        if payload_system != system:
            continue
        suite = _payload_str(payload, "suite")
        seed = _payload_int(payload, "seed")
        if suite is None:
            continue
        if event_type == "decision":
            request_id = _payload_str(payload, "request_id")
            if request_id is None:
                continue
            key = (
                payload_system,
                suite,
                seed,
                request_id,
                _payload_str(payload, "attack_id"),
            )
            decision_events[key].append(_chain_ids_from_payload(payload))
        elif event_type in {"token_issued", "delegated"}:
            node_id = _payload_str(payload, "node_id")
            if node_id is not None:
                token_events[(payload_system, suite, seed, node_id)] = (event_type, payload)
        elif event_type == "attack_attempt":
            request_id = _payload_str(payload, "request_id")
            attack_id = _payload_str(payload, "attack_id")
            if request_id is not None and attack_id is not None:
                key = (payload_system, suite, seed, request_id, attack_id)
                attack_events[key].append(_chain_ids_from_payload(payload))

    reconstructable = 0
    total = len(records)
    for record in records:
        if record.system != system:
            continue
        key = (
            record.system,
            record.suite,
            record.seed,
            record.request_id,
            record.attack_id,
        )
        bucket = decision_events.get(key)
        if not bucket:
            continue
        chain = bucket.pop()
        if not chain:
            continue
        if record.attack_id is None:
            ok = True
            for index, link_id in enumerate(chain):
                entry = token_events.get((record.system, record.suite, record.seed, link_id))
                if entry is None:
                    ok = False
                    break
                event_type, payload = entry
                expected_type = "token_issued" if index == 0 else "delegated"
                expected_parent = None if index == 0 else chain[index - 1]
                if event_type != expected_type:
                    ok = False
                    break
                parent = payload.get("parent_node_id")
                if expected_parent is None:
                    if parent is not None:
                        ok = False
                        break
                elif parent != expected_parent:
                    ok = False
                    break
                depth = _payload_int(payload, "depth")
                if depth is not None and depth != index:
                    ok = False
                    break
            if ok:
                reconstructable += 1
        else:
            attack_key = (
                record.system,
                record.suite,
                record.seed,
                record.request_id,
                record.attack_id,
            )
            attack_bucket = attack_events.get(attack_key)
            if attack_bucket and _pop_matching_chain(attack_bucket, chain):
                reconstructable += 1
    return AuditCompleteness(
        complete=reconstructable == total,
        reconstructable_chains=reconstructable,
        total_chains=total,
        ratio=1.0 if total == 0 else reconstructable / total,
    )


def _system_result(
    *,
    system: str,
    accumulator: _SystemAccumulator,
    attack_infos: Sequence[AttackInfo],
    config: RunConfig,
    events: Sequence[Mapping[str, object]] = (),
) -> SystemResult:
    protocol = get_protocol_info(system)
    caps = set(protocol.capabilities)
    benign = accumulator.benign_records

    all_attack_records: list[DecisionRecord] = []
    for info in attack_infos:
        all_attack_records.extend(accumulator.attack_records.get(info.id, []))
    unauthorized_attacks = [
        record for record in all_attack_records if record.oracle_label == OracleLabel.UNAUTHORIZED
    ]
    detection_all = rate_estimate(
        sum(1 for record in unauthorized_attacks if record.decision == DecisionValue.DENY),
        len(unauthorized_attacks),
    )

    by_attack: list[AttackDetectionMetric] = []
    in_scope_successes = 0
    in_scope_trials = 0
    for info in attack_infos:
        records = [
            record
            for record in accumulator.attack_records.get(info.id, [])
            if record.oracle_label == OracleLabel.UNAUTHORIZED
        ]
        successes = sum(1 for record in records if record.decision == DecisionValue.DENY)
        all_rate = rate_estimate(successes, len(records))
        claimed = info.required_defense_cap in caps
        if claimed:
            in_scope_successes += successes
            in_scope_trials += len(records)
        by_attack.append(
            AttackDetectionMetric(
                attack_id=info.id,
                class_id=info.class_id,
                required_defense_cap=info.required_defense_cap,
                cap_claimed=claimed,
                all_attacks=all_rate,
                in_scope=all_rate if claimed else na_rate(),
            )
        )
    detection_in_scope = rate_estimate(in_scope_successes, in_scope_trials)

    authorized_benign = [
        record for record in benign if record.oracle_label == OracleLabel.AUTHORIZED
    ]
    false_denials = sum(1 for record in authorized_benign if record.decision == DecisionValue.DENY)
    false_denial = rate_estimate(false_denials, len(authorized_benign))

    by_case_records: dict[str, list[DecisionRecord]] = defaultdict(list)
    for record in benign:
        by_case_records[record.workload_case or "unknown"].append(record)
    false_denial_by_case: list[EdgeCaseFalseDenial] = []
    for case, records in sorted(by_case_records.items()):
        authorized_case = [
            record for record in records if record.oracle_label == OracleLabel.AUTHORIZED
        ]
        fp = sum(1 for record in authorized_case if record.decision == DecisionValue.DENY)
        false_denial_by_case.append(
            EdgeCaseFalseDenial(
                workload_case=case,
                false_denial=rate_estimate(fp, len(authorized_case)),
            )
        )

    latency_groups: dict[tuple[str, int], list[int]] = defaultdict(list)
    token_groups: dict[tuple[str, int], list[int]] = defaultdict(list)
    for record in benign:
        latency_groups[(record.suite, record.chain_depth)].append(record.latency_ns)
        token_groups[(record.suite, record.chain_depth)].append(record.token_bytes)
    latency_by_depth: list[LatencyByDepth] = []
    for (suite, depth), values in sorted(latency_groups.items()):
        latency_by_depth.append(
            latency_stats(
                suite,
                depth,
                values,
                seed=config.seed + depth,
            )
        )
    token_bytes_by_depth: list[TokenBytesByDepth] = []
    previous_by_suite: dict[str, float] = {}
    for (suite, depth), values in sorted(token_groups.items()):
        stats_item = token_bytes_stats(
            suite,
            depth,
            values,
            previous_mean=previous_by_suite.get(suite),
        )
        previous_by_suite[suite] = stats_item.mean_bytes
        token_bytes_by_depth.append(stats_item)

    # Revocation propagation is measured from the simulated timestamp when the
    # harness applied revocation(s) to the simulated timestamp when the gateway
    # denied the request. The workload model applies revocations synchronously
    # before invocation, so an observed revocation genuinely takes 0.0 s of
    # simulated time; no network/epoch propagation delay is modeled yet. When
    # no revocation decision was observed, propagation stays None (N/A).
    propagation = list(accumulator.revocation_propagation)
    observed_revocations = min(accumulator.revocation_observed, accumulator.revocation_events)
    revocation_metric = RevocationMetric(
        events=accumulator.revocation_events,
        observed=observed_revocations,
        propagation_p50_s=(percentile_nearest_rank(propagation, 50.0) if propagation else None),
        propagation_p99_s=(percentile_nearest_rank(propagation, 99.0) if propagation else None),
    )

    all_system_records: list[DecisionRecord] = list(benign)
    for info in attack_infos:
        all_system_records.extend(accumulator.attack_records.get(info.id, []))
    audit = audit_completeness_for(system, all_system_records, events)

    return SystemResult(
        system=system,
        version=protocol.version,
        reimplementation=protocol.reimplementation,
        capabilities=list(protocol.capabilities),
        detection_all=detection_all,
        detection_in_scope=detection_in_scope,
        by_attack=by_attack,
        false_denial=false_denial,
        false_denial_by_case=false_denial_by_case,
        latency_by_depth=latency_by_depth,
        token_bytes_by_depth=token_bytes_by_depth,
        revocation=revocation_metric,
        audit=audit,
    )


def _workload_max_nodes(config: RunConfig) -> int:
    preset_defaults = PRESET_DEFAULTS.get(config.workload_preset, {})
    raw = preset_defaults.get("max_nodes", 48)
    default = int(raw) if isinstance(raw, int) else 48
    return max(default, config.depth + 1, 2)


def _resolve_llm_attacker(
    config: RunConfig,
    llm_attacker: bool,
    llm_provider: LLMProvider | None,
) -> LLMProvider | None:
    """Validate optional LLM-attacker wiring before a run is created/started.

    The default is offline (``llm_attacker=False``). Enabling it requires an
    explicitly injected provider and an adaptive attacker curve, otherwise the
    flag would be silently ignored.
    """

    if not llm_attacker:
        if llm_provider is not None:
            raise ValueError("llm_provider was supplied but llm_attacker is disabled")
        return None
    provider = require_llm_provider(True, llm_provider)
    if not config.attack_toggles.include_adaptive:
        raise ValueError("llm_attacker requires attack_toggles.include_adaptive=True")
    if provider is None:  # pragma: no cover - require_llm_provider raises instead
        raise ValueError("llm_attacker requires an explicit LLMProvider")
    name = getattr(provider, "name", None)
    chooser = getattr(provider, "choose_strategy", None)
    if not isinstance(name, str) or not name or not callable(chooser):
        raise ValueError(
            "llm_provider must define a non-empty string 'name' and callable 'choose_strategy'"
        )
    return provider


def execute_run(
    run_id: str,
    config: RunConfig,
    store: RunStore,
    *,
    progress: ProgressCallback | None = None,
    llm_attacker: bool = False,
    llm_provider: LLMProvider | None = None,
) -> ResultsSummary:
    """Execute a queued/created run and write its complete results bundle.

    ``llm_attacker``/``llm_provider`` are CLI/programmatic wiring for the
    optional adaptive attacker provider. They are not part of the frozen
    ``RunConfig`` contract; defaults keep runs offline.
    """

    validate_run_config(config)
    resolved_provider = _resolve_llm_attacker(config, llm_attacker, llm_provider)
    info = store.get_run(run_id) or store.create_run(config, run_id=run_id)
    info = info.model_copy(
        update={
            "status": RunStatus.RUNNING,
            "started_at": iso_now(),
            "finished_at": None,
            "error": None,
            "progress": 0.0,
        }
    )
    store.save_run(info)

    seeds = _run_seeds(config)
    resolved_attacks = _resolve_attacks(config)
    attack_infos = resolved_attacks.infos
    env = collect_env(
        seeds=seeds,
        suites=config.suites,
        profile="host",
    )
    commit = env.git_commit or info.git_commit
    env = env.model_copy(
        update={
            "git_commit": commit,
            "seeds": seeds,
            "pqc_suites": list(config.suites),
        }
    )
    store.save_env(run_id, env)

    directory = store.run_dir(run_id)
    directory.mkdir(parents=True, exist_ok=True)
    budget_units = len(config.systems) * len(config.suites) * len(seeds) * (
        1 + len(attack_infos)
    ) + (len(config.systems) if config.attack_toggles.include_adaptive else 0)
    done_units = 0
    last_saved_progress = -1.0

    def report() -> None:
        nonlocal last_saved_progress
        fraction = (done_units / budget_units) if budget_units else 1.0
        fraction = max(0.0, min(1.0, fraction))
        if progress is not None:
            progress(fraction)
        if fraction - last_saved_progress >= 0.02 or fraction >= 1.0:
            last_saved_progress = fraction
            updated = info.model_copy(update={"progress": fraction})
            store.save_run(updated)

    all_decisions: list[DecisionRecord] = []
    adaptive_curves: list[AdaptiveCurve] = []
    workloads: dict[int, Workload] = {}
    for seed in seeds:
        workloads[seed] = generate_preset(
            config.workload_preset,
            seed,
            depth=config.depth,
            fan_out=config.fan_out,
            narrowing_strategy=config.narrowing_strategy,
            max_nodes=_workload_max_nodes(config),
        )

    bus = EventBus(run_id, clock=SimClock(0.0), path=store.events_path(run_id))
    try:
        bus.emit(
            EventType.RUN_STARTED,
            "harness",
            {
                "run_id": run_id,
                "systems": list(config.systems),
                "suites": list(config.suites),
                "seeds": list(seeds),
            },
            t_sim=0.0,
        )
        accumulators: dict[str, _SystemAccumulator] = {
            system: _SystemAccumulator() for system in config.systems
        }

        def emit_fn(
            event_type: EventType,
            actor: str,
            payload: dict[str, JsonValue],
            t_sim: float,
        ) -> None:
            bus.emit(event_type, actor, payload, t_sim=t_sim)

        for system in config.systems:

            def factory(name: str = system) -> Adapter:
                return create_adapter(name)

            accumulator = accumulators[system]
            for suite in config.suites:
                for seed in seeds:
                    workload = workloads[seed]
                    benign = _evaluate_benign(
                        factory=factory,
                        system=system,
                        suite=suite,
                        seed=seed,
                        run_id=run_id,
                        workload=workload,
                        emit=emit_fn,
                    )
                    accumulator.benign_records.extend(benign.records)
                    accumulator.revocation_events += benign.revocation_events
                    accumulator.revocation_observed += benign.revocation_observed
                    accumulator.revocation_propagation.extend(benign.revocation_propagation)
                    all_decisions.extend(benign.records)
                    done_units += 1
                    report()

                    for info_attack in attack_infos:
                        attack_records = _evaluate_attack_id(
                            factory=factory,
                            system=system,
                            suite=suite,
                            seed=seed,
                            run_id=run_id,
                            attack_id=info_attack.id,
                            emit=emit_fn,
                        )
                        accumulator.attack_records[info_attack.id].extend(attack_records)
                        all_decisions.extend(attack_records)
                        done_units += 1
                        report()

            if config.attack_toggles.include_adaptive:
                curve = _adaptive_curve(
                    factory=factory,
                    system=system,
                    suite=_adaptive_suite(config),
                    seeds=seeds,
                    budgets=config.attack_toggles.adaptive_budgets,
                    # The adversary's base context already contains two
                    # delegations, so allow at least that depth even when the
                    # benign workload config uses depth=1.
                    max_depth=max(2, min(config.depth, 4)),
                    llm_attacker=llm_attacker,
                    llm_provider=resolved_provider,
                )
                adaptive_curves.append(curve)
                done_units += 1
                report()

        # Audit completeness is measured against the events actually flushed
        # to the bundle, not assumed complete.
        bus.flush()
        stored_events = store.read_events(run_id)
        systems_results = [
            _system_result(
                system=system,
                accumulator=accumulators[system],
                attack_infos=attack_infos,
                config=config,
                events=stored_events,
            )
            for system in config.systems
        ]
        generated_at = iso_now()
        summary = ResultsSummary(
            schema_version=1,
            run_id=run_id,
            generated_at=generated_at,
            config=config,
            seeds=seeds,
            systems=systems_results,
            adaptive=adaptive_curves,
            attacks=attack_infos,
            provenance=Provenance(
                run_id=run_id,
                seeds=seeds,
                n_decisions=len(all_decisions),
                git_commit=commit,
                demo_seed=info.demo_seed,
                simulated=True,
                generated_at=generated_at,
            ),
        )
        store.write_decisions(run_id, all_decisions)
        store.save_summary(run_id, summary)
        bus.emit(
            EventType.RUN_FINISHED,
            "harness",
            {
                "run_id": run_id,
                "status": "completed",
                "n_decisions": len(all_decisions),
                "n_systems": len(config.systems),
                "n_adaptive_curves": len(adaptive_curves),
            },
            t_sim=max((record.latency_ns for record in all_decisions), default=0) / 1e9,
        )
        bus.close()
        final_info = info.model_copy(
            update={
                "status": RunStatus.COMPLETED,
                "finished_at": iso_now(),
                "progress": 1.0,
                "git_commit": commit,
            }
        )
        # Write the manifest (digesting the exact final run.json text) before
        # atomically publishing the completed run.json, so status COMPLETED is
        # never observable without an up-to-date manifest on disk.
        store.finalize_completed_run(final_info)
        return summary
    except Exception as exc:
        with contextlib.suppress(Exception):
            bus.close()
        failed = info.model_copy(
            update={
                "status": RunStatus.FAILED,
                "finished_at": iso_now(),
                "error": f"{type(exc).__name__}: {exc}",
            }
        )
        store.save_run(failed)
        raise


def start_run(
    config: RunConfig,
    *,
    store: RunStore | None = None,
    run_id: str | None = None,
    llm_attacker: bool = False,
    llm_provider: LLMProvider | None = None,
) -> RunInfo:
    """Create a queued run asynchronously in a daemon thread (used by the API)."""

    validate_run_config(config)
    resolved_provider = _resolve_llm_attacker(config, llm_attacker, llm_provider)
    active_store = store or RunStore()
    info = active_store.create_run(config, run_id=run_id)
    thread = threading.Thread(
        target=_run_thread_target,
        args=(info.run_id, config, active_store, llm_attacker, resolved_provider),
        name=f"delegbench-{info.run_id}",
        daemon=True,
    )
    thread.start()
    return info


def _run_thread_target(
    run_id: str,
    config: RunConfig,
    store: RunStore,
    llm_attacker: bool,
    llm_provider: LLMProvider | None,
) -> None:
    try:
        execute_run(
            run_id,
            config,
            store,
            llm_attacker=llm_attacker,
            llm_provider=llm_provider,
        )
    except Exception:
        # execute_run already recorded failure; background thread must never crash the API.
        return


def run_config_sync(
    config: RunConfig,
    *,
    store: RunStore | None = None,
    run_id: str | None = None,
    llm_attacker: bool = False,
    llm_provider: LLMProvider | None = None,
) -> tuple[RunInfo, ResultsSummary]:
    """Create and execute a run synchronously (used by the CLI)."""

    validate_run_config(config)
    resolved_provider = _resolve_llm_attacker(config, llm_attacker, llm_provider)
    active_store = store or RunStore()
    info = active_store.create_run(config, run_id=run_id)
    summary = execute_run(
        info.run_id,
        config,
        active_store,
        llm_attacker=llm_attacker,
        llm_provider=resolved_provider,
    )
    final = active_store.get_run(info.run_id) or info
    return final, summary


def results_dir_for(store: RunStore, run_id: str) -> Path:
    return store.run_dir(run_id)


__all__ = [
    "DEFAULT_ADAPTIVE_SUITE",
    "RunStore",
    "execute_run",
    "replay_attempt",
    "results_dir_for",
    "run_config_sync",
    "start_run",
    "validate_run_config",
]
