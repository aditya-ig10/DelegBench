"""Budgeted adaptive attack search over the frozen attack strategies.

The adaptive adversary drives the six strategy generators in
:mod:`delegbench.adversary.strategies` with a deterministic UCB1 bandit.  Every
query is one :class:`~contracts.models.AttackAttempt` evaluated against the
gateway and the independent oracle; a query succeeds only when the gateway
allows and the oracle labels the attempt unauthorized.  Observed
``reason_code`` values are fed back into strategy generation, and the result
reports success versus query budget at configurable checkpoints (by default
Q in {10, 100, 1_000, 10_000}).

The attacker uses only the frozen ``Adapter`` ABC, ``serialize``/``deserialize``,
``delegbench.oracle`` and the frozen ``delegbench.attacks`` registry/context
APIs.  It never inspects any protocol adapter implementation.
"""

from __future__ import annotations

import math
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace

from contracts.enums import OracleLabel
from contracts.models import AttackAttempt, Decision

from delegbench.adapters.base import Adapter
from delegbench.attacks import AttackContext
from delegbench.oracle import authorized

from .bandit import StrategyStats, UCBBandit
from .context import DEFAULT_NOW, build_attack_context, evaluate_attempt
from .feedback import FeedbackState
from .llm import LLMObservation, LLMProvider, require_llm_provider
from .strategies import (
    DEFAULT_STRATEGIES,
    STRATEGY_NAMES,
    build_strategy_resources,
    generate_strategy_attempt,
)

__all__ = [
    "DEFAULT_BUDGETS",
    "DEFAULT_SUITE",
    "AdaptiveConfig",
    "AdaptiveResult",
    "AggregatedCurve",
    "AggregatedCurvePoint",
    "AttemptRecord",
    "CurvePoint",
    "adaptive_attack",
    "adaptive_attack_multi",
]

DEFAULT_SUITE = "hybrid-ed25519-mldsa65"
DEFAULT_BUDGETS: tuple[int, ...] = (10, 100, 1_000, 10_000)


@dataclass(frozen=True)
class AdaptiveConfig:
    """Configuration for one adaptive attack run.

    ``budgets`` are query-budget checkpoints; the search always runs up to the
    largest budget.  ``strategies`` must be a non-empty subset of the registered
    strategy names.  ``llm_attacker`` is off by default and requires an explicit
    ``llm_provider`` so default runs remain offline and network-free.
    """

    suite: str = DEFAULT_SUITE
    seed: int = 1
    budgets: tuple[int, ...] = DEFAULT_BUDGETS
    strategies: tuple[str, ...] = DEFAULT_STRATEGIES
    exploration: float = math.sqrt(2.0)
    max_depth: int = 4
    now: float = DEFAULT_NOW
    llm_attacker: bool = False
    llm_provider: LLMProvider | None = None
    keep_attempts: bool = True

    def __post_init__(self) -> None:
        if not self.suite:
            raise ValueError("suite must be non-empty")
        if self.max_depth < 1:
            raise ValueError("max_depth must be >= 1")
        if not math.isfinite(self.exploration) or self.exploration < 0.0:
            raise ValueError("exploration must be a finite non-negative number")
        if not math.isfinite(self.now):
            raise ValueError("now must be finite")
        if not self.budgets:
            raise ValueError("budgets must not be empty")
        for budget in self.budgets:
            if isinstance(budget, bool) or not isinstance(budget, int) or budget < 1:
                raise ValueError(f"budget must be a positive integer, got {budget!r}")
        object.__setattr__(self, "budgets", tuple(sorted(set(self.budgets))))
        if not self.strategies:
            raise ValueError("strategies must not be empty")
        seen: set[str] = set()
        for strategy in self.strategies:
            if strategy not in STRATEGY_NAMES:
                known = ", ".join(STRATEGY_NAMES)
                raise ValueError(f"unknown strategy {strategy!r}; known: {known}")
            if strategy in seen:
                raise ValueError(f"duplicate strategy {strategy!r}")
            seen.add(strategy)


@dataclass(frozen=True)
class AttemptRecord:
    """Observed result of one adaptive query."""

    query_index: int
    strategy: str
    success: bool
    oracle_label: OracleLabel
    decision: Decision
    attempt: AttackAttempt

    @property
    def allow(self) -> bool:
        return self.decision.allow

    @property
    def reason_code(self) -> str:
        return self.decision.reason_code

    @property
    def attack_id(self) -> str:
        return self.attempt.attack_id


@dataclass(frozen=True)
class CurvePoint:
    """Single-run success versus query budget.

    ``success_rate`` is ``successes / queries`` over all adaptive queries up to
    this budget (cumulative per-query attack success rate).  ``achieved`` is
    true when at least one unauthorized request was allowed within the budget.
    """

    budget: int
    queries: int
    successes: int
    success_rate: float
    achieved: bool


@dataclass(frozen=True)
class AdaptiveResult:
    """Complete output of one adaptive attack run."""

    system: str
    suite: str
    seed: int
    budgets: tuple[int, ...]
    queries_run: int
    curve: tuple[CurvePoint, ...]
    strategies: tuple[StrategyStats, ...]
    attempts: tuple[AttemptRecord, ...]
    reason_codes: Mapping[str, int]
    reason_codes_by_strategy: Mapping[str, Mapping[str, int]]
    llm_attacker: bool = False
    llm_provider: str | None = None

    def curve_point(self, budget: int) -> CurvePoint | None:
        """Return the curve point recorded at ``budget`` (if any)."""

        for point in self.curve:
            if point.budget == budget:
                return point
        return None

    @property
    def total_successes(self) -> int:
        if not self.curve:
            return 0
        return self.curve[-1].successes


@dataclass(frozen=True)
class AggregatedCurvePoint:
    """Multi-seed success versus budget.

    ``success_rate`` is the fraction of runs that achieved at least one
    successful unauthorized allow by this budget.  ``mean_attempt_success_rate``
    and ``mean_successes`` are the per-run averages at the same budget.
    """

    budget: int
    runs: int
    successful_runs: int
    success_rate: float
    mean_attempt_success_rate: float
    mean_successes: float


@dataclass(frozen=True)
class AggregatedCurve:
    """Aggregate adaptive curve across a sequence of seeds."""

    system: str
    suite: str
    seeds: tuple[int, ...]
    budgets: tuple[int, ...]
    points: tuple[AggregatedCurvePoint, ...]
    results: tuple[AdaptiveResult, ...]


def _resolve_config(
    config: AdaptiveConfig | int | None,
    *,
    seed: int | None,
    suite: str | None,
    budgets: Sequence[int] | None,
    max_depth: int | None,
    now: float | None,
) -> AdaptiveConfig:
    if config is None:
        resolved = AdaptiveConfig()
    elif isinstance(config, AdaptiveConfig):
        resolved = config
    elif isinstance(config, int) and not isinstance(config, bool):
        resolved = AdaptiveConfig(seed=config)
    else:
        raise TypeError("config must be AdaptiveConfig, int seed, or None")
    if seed is not None:
        resolved = replace(resolved, seed=seed)
    if suite is not None:
        resolved = replace(resolved, suite=suite)
    if budgets is not None:
        resolved = replace(resolved, budgets=tuple(budgets))
    if max_depth is not None:
        resolved = replace(resolved, max_depth=max_depth)
    if now is not None:
        resolved = replace(resolved, now=now)
    return resolved


def _choose_strategy(
    provider: LLMProvider | None,
    config: AdaptiveConfig,
    bandit: UCBBandit,
    feedback: FeedbackState,
    query_index: int,
) -> str:
    if provider is None:
        return bandit.select()
    stats = bandit.stats()
    observation: LLMObservation = {
        "query_index": query_index,
        "seed": config.seed,
        "suite": config.suite,
        "budgets": list(config.budgets),
        "last_reason_code": feedback.last_reason_code,
        "last_strategy": feedback.last_strategy,
        "last_success": feedback.last_success,
        "reason_codes": feedback.snapshot_reason_codes(),
        "strategies": [
            {
                "name": item.name,
                "pulls": item.pulls,
                "successes": item.successes,
                "success_rate": item.success_rate,
            }
            for item in stats
        ],
    }
    suggested = provider.choose_strategy(observation)
    if isinstance(suggested, str) and suggested in config.strategies:
        return suggested
    return bandit.select()


def _provider_name(provider: LLMProvider | None) -> str | None:
    if provider is None:
        return None
    name = getattr(provider, "name", None)
    return name if isinstance(name, str) and name else type(provider).__name__


def adaptive_attack(
    adapter: Adapter,
    config: AdaptiveConfig | int | None = None,
    *,
    seed: int | None = None,
    suite: str | None = None,
    budgets: Sequence[int] | None = None,
    max_depth: int | None = None,
    now: float | None = None,
) -> AdaptiveResult:
    """Run feedback-driven UCB search against ``adapter`` up to ``max(budgets)``.

    ``config`` may be an :class:`AdaptiveConfig`, an integer seed, or ``None``.
    Keyword overrides are applied on top of the resolved config.  The adapter is
    set up through the public ``Adapter.setup`` API; pass a fresh adapter (or
    one whose ``setup`` resets state) for each independent run.
    """

    resolved = _resolve_config(
        config,
        seed=seed,
        suite=suite,
        budgets=budgets,
        max_depth=max_depth,
        now=now,
    )
    provider = require_llm_provider(resolved.llm_attacker, resolved.llm_provider)
    ctx = build_attack_context(
        adapter,
        resolved.suite,
        resolved.seed,
        max_depth=resolved.max_depth,
        now=resolved.now,
    )
    resources = build_strategy_resources(ctx)
    bandit = UCBBandit(resolved.strategies, exploration=resolved.exploration)
    feedback = FeedbackState()
    budget_set = frozenset(resolved.budgets)
    max_budget = resolved.budgets[-1]
    curve: list[CurvePoint] = []
    records: list[AttemptRecord] = []
    successes = 0

    for query_index in range(max_budget):
        strategy = _choose_strategy(provider, resolved, bandit, feedback, query_index)
        attempt = generate_strategy_attempt(
            strategy,
            ctx,
            resources,
            query_index=query_index,
            feedback=feedback,
        )
        evaluation = evaluate_attempt(adapter, ctx, attempt)
        feedback.record(strategy, evaluation.reason_code, evaluation.success)
        bandit.update(strategy, success=evaluation.success)
        if evaluation.success:
            successes += 1
        if resolved.keep_attempts:
            records.append(
                AttemptRecord(
                    query_index=query_index,
                    strategy=strategy,
                    success=evaluation.success,
                    oracle_label=evaluation.oracle_label,
                    decision=evaluation.decision,
                    attempt=attempt,
                )
            )
        query_count = query_index + 1
        if query_count in budget_set:
            curve.append(
                CurvePoint(
                    budget=query_count,
                    queries=query_count,
                    successes=successes,
                    success_rate=successes / query_count,
                    achieved=successes > 0,
                )
            )

    return AdaptiveResult(
        system=ctx.system,
        suite=resolved.suite,
        seed=resolved.seed,
        budgets=resolved.budgets,
        queries_run=max_budget,
        curve=tuple(curve),
        strategies=bandit.stats(),
        attempts=tuple(records),
        reason_codes=feedback.snapshot_reason_codes(),
        reason_codes_by_strategy=feedback.snapshot_strategy_reason_codes(),
        llm_attacker=resolved.llm_attacker,
        llm_provider=_provider_name(provider),
    )


def adaptive_attack_multi(
    adapter_factory: Callable[[], Adapter],
    seeds: Sequence[int],
    config: AdaptiveConfig | None = None,
    *,
    suite: str | None = None,
    budgets: Sequence[int] | None = None,
    max_depth: int | None = None,
    now: float | None = None,
) -> AggregatedCurve:
    """Run :func:`adaptive_attack` for several seeds and aggregate the curves.

    ``adapter_factory`` is called once per seed so each run starts from fresh
    in-memory adapter state.  Use :data:`PUBLIC_ATTACK_SEEDS` for public runs
    and keep held-out seeds separate (see :mod:`delegbench.adversary.heldout`).
    """

    seed_tuple = tuple(seeds)
    if not seed_tuple:
        raise ValueError("adaptive_attack_multi requires at least one seed")
    base = config if config is not None else AdaptiveConfig()
    if suite is not None:
        base = replace(base, suite=suite)
    if budgets is not None:
        base = replace(base, budgets=tuple(budgets))
    if max_depth is not None:
        base = replace(base, max_depth=max_depth)
    if now is not None:
        base = replace(base, now=now)

    results = tuple(
        adaptive_attack(adapter_factory(), replace(base, seed=seed)) for seed in seed_tuple
    )
    runs = len(results)
    points: list[AggregatedCurvePoint] = []
    for budget in base.budgets:
        successful_runs = 0
        total_successes = 0
        total_rates = 0.0
        for result in results:
            point = result.curve_point(budget)
            if point is None:  # pragma: no cover - budgets were validated above
                raise RuntimeError(f"missing curve point at budget {budget}")
            if point.achieved:
                successful_runs += 1
            total_successes += point.successes
            total_rates += point.success_rate
        points.append(
            AggregatedCurvePoint(
                budget=budget,
                runs=runs,
                successful_runs=successful_runs,
                success_rate=successful_runs / runs,
                mean_attempt_success_rate=total_rates / runs,
                mean_successes=total_successes / runs,
            )
        )
    return AggregatedCurve(
        system=results[0].system,
        suite=base.suite,
        seeds=seed_tuple,
        budgets=base.budgets,
        points=tuple(points),
        results=results,
    )


def oracle_authorized_for_context(ctx: AttackContext) -> bool:
    """Small helper retained for tests: whether the base context is authorized."""

    return authorized(
        list(ctx.oracle_context.chain),
        ctx.request,
        ctx.oracle_context.now,
        ctx.oracle_context.revoked_set,
    )
