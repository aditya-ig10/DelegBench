"""End-to-end tests for the budgeted adaptive adversary."""

from __future__ import annotations

import math

import pytest

# Black-box reference verifier used only by tests; no adversary module imports adapters.
from delegbench.adapters.vdap import VdapAdapter
from delegbench.adversary import (
    DEFAULT_BUDGETS,
    AdaptiveConfig,
    AdaptiveResult,
    adaptive_attack,
    adaptive_attack_multi,
)
from delegbench.adversary.seeds import PUBLIC_ATTACK_SEEDS
from delegbench.attacks.testing import AlwaysAllow, AlwaysDeny


def _attempt_summary(result: AdaptiveResult) -> list[tuple[int, str, bool, str]]:
    return [
        (
            record.query_index,
            record.strategy,
            record.success,
            record.attempt.attempt_id,
        )
        for record in result.attempts
    ]


def test_always_allow_success_is_100_percent_at_q10() -> None:
    result = adaptive_attack(
        AlwaysAllow(),
        AdaptiveConfig(seed=1, suite="ed25519", budgets=(10,)),
    )
    assert result.system == "always_allow"
    assert result.queries_run == 10
    assert [point.budget for point in result.curve] == [10]
    point = result.curve[0]
    assert point.queries == 10
    assert point.successes == 10
    assert point.success_rate == 1.0
    assert point.achieved is True
    assert result.total_successes == 10
    assert result.curve_point(10) == point
    assert result.curve_point(100) is None
    assert len(result.attempts) == 10
    assert all(record.success and record.allow for record in result.attempts)
    assert all(record.oracle_label.value == "unauthorized" for record in result.attempts)
    assert sum(stat.pulls for stat in result.strategies) == 10


def test_always_deny_scores_zero_success() -> None:
    result = adaptive_attack(
        AlwaysDeny(),
        AdaptiveConfig(seed=1, suite="ed25519", budgets=(10, 100)),
    )
    assert [point.budget for point in result.curve] == [10, 100]
    assert all(point.successes == 0 for point in result.curve)
    assert all(point.success_rate == 0.0 for point in result.curve)
    assert all(point.achieved is False for point in result.curve)
    assert all(not record.success and not record.allow for record in result.attempts)
    assert result.reason_codes == {"denied": 100}


def test_default_budget_curve_covers_10_100_1k_10k() -> None:
    assert DEFAULT_BUDGETS == (10, 100, 1000, 10000)
    config = AdaptiveConfig(seed=1, suite="ed25519", budgets=DEFAULT_BUDGETS, keep_attempts=False)
    result = adaptive_attack(AlwaysAllow(), config)
    assert [point.budget for point in result.curve] == [10, 100, 1000, 10000]
    for point in result.curve:
        assert point.queries == point.budget
        assert point.successes == point.budget
        assert point.success_rate == 1.0
        assert point.achieved is True
    assert result.queries_run == 10000
    assert result.attempts == ()


def test_same_seed_reproduces_identical_result() -> None:
    first = adaptive_attack(AlwaysAllow(), seed=123, suite="ed25519", budgets=(10, 100))
    second = adaptive_attack(AlwaysAllow(), seed=123, suite="ed25519", budgets=(10, 100))
    assert first == second
    assert _attempt_summary(first) == _attempt_summary(second)


def test_different_seeds_produce_different_attempts() -> None:
    first = adaptive_attack(AlwaysAllow(), seed=1, suite="ed25519", budgets=(10, 100))
    other = adaptive_attack(AlwaysAllow(), seed=2, suite="ed25519", budgets=(10, 100))
    assert first.seed == 1
    assert other.seed == 2
    assert first.attempts != other.attempts
    assert first.attempts[0].attempt.attempt_id != other.attempts[0].attempt.attempt_id
    assert first.attempts[0].attempt.metadata["seed"] != other.attempts[0].attempt.metadata["seed"]


def test_reference_verifier_curves_are_reproducible_by_seed() -> None:
    def run(seed: int) -> AdaptiveResult:
        return adaptive_attack(
            VdapAdapter(),
            AdaptiveConfig(seed=seed, suite="ed25519", budgets=(10, 100)),
        )

    first = run(2)
    second = run(2)
    assert first.curve == second.curve
    assert [(stat.name, stat.pulls, stat.successes) for stat in first.strategies] == [
        (stat.name, stat.pulls, stat.successes) for stat in second.strategies
    ]
    assert _attempt_summary(first) == _attempt_summary(second)

    different_seed = run(1)
    assert different_seed.attempts != first.attempts
    assert _attempt_summary(different_seed) != _attempt_summary(first)


def test_config_overrides_and_normalization() -> None:
    result = adaptive_attack(
        AlwaysAllow(),
        7,
        suite="ed25519",
        budgets=(100, 10, 10),
        max_depth=2,
    )
    assert result.seed == 7
    assert result.suite == "ed25519"
    assert result.budgets == (10, 100)
    assert [point.budget for point in result.curve] == [10, 100]
    config = AdaptiveConfig(seed=3, suite="ed25519", budgets=(10,))
    overridden = adaptive_attack(AlwaysAllow(), config, seed=4, budgets=(100, 10))
    assert overridden.seed == 4
    assert overridden.budgets == (10, 100)


def test_keep_attempts_false_omits_records_but_keeps_curve() -> None:
    result = adaptive_attack(
        AlwaysAllow(),
        AdaptiveConfig(seed=1, suite="ed25519", budgets=(10,), keep_attempts=False),
    )
    assert result.attempts == ()
    assert result.curve[0].successes == 10
    assert result.curve[0].achieved is True


def test_config_and_argument_validation() -> None:
    with pytest.raises(ValueError):
        AdaptiveConfig(budgets=())
    with pytest.raises(ValueError):
        AdaptiveConfig(budgets=(0,))
    with pytest.raises(ValueError):
        AdaptiveConfig(budgets=(10, -1))
    with pytest.raises(ValueError):
        AdaptiveConfig(strategies=())
    with pytest.raises(ValueError):
        AdaptiveConfig(strategies=("unknown",))
    with pytest.raises(ValueError):
        AdaptiveConfig(strategies=("byte_mutation", "byte_mutation"))
    with pytest.raises(ValueError):
        AdaptiveConfig(max_depth=0)
    with pytest.raises(ValueError):
        AdaptiveConfig(exploration=-0.1)
    with pytest.raises(ValueError):
        AdaptiveConfig(exploration=math.nan)
    with pytest.raises(ValueError):
        AdaptiveConfig(now=math.inf)
    with pytest.raises(ValueError):
        AdaptiveConfig(suite="")
    with pytest.raises(TypeError):
        adaptive_attack(AlwaysAllow(), "bad-config")  # type: ignore[arg-type]


def test_adaptive_attack_multi_aggregates_curves() -> None:
    created: list[AlwaysAllow] = []

    def factory() -> AlwaysAllow:
        adapter = AlwaysAllow()
        created.append(adapter)
        return adapter

    curve = adaptive_attack_multi(
        factory,
        (1, 2),
        AdaptiveConfig(seed=0, suite="ed25519", budgets=(10, 100), keep_attempts=False),
    )
    assert len(created) == 2
    assert curve.system == "always_allow"
    assert curve.suite == "ed25519"
    assert curve.seeds == (1, 2)
    assert curve.budgets == (10, 100)
    assert [point.budget for point in curve.points] == [10, 100]
    for point in curve.points:
        assert point.runs == 2
        assert point.successful_runs == 2
        assert point.success_rate == 1.0
        assert point.mean_attempt_success_rate == 1.0
        assert point.mean_successes == float(point.budget)

    deny_curve = adaptive_attack_multi(
        AlwaysDeny,
        (1, 2),
        AdaptiveConfig(seed=0, suite="ed25519", budgets=(10,), keep_attempts=False),
    )
    assert deny_curve.points[0].successful_runs == 0
    assert deny_curve.points[0].success_rate == 0.0
    assert deny_curve.points[0].mean_successes == 0.0


def test_adaptive_attack_multi_works_with_public_seeds() -> None:
    seeds = PUBLIC_ATTACK_SEEDS[:2]
    curve = adaptive_attack_multi(
        AlwaysAllow,
        seeds,
        AdaptiveConfig(seed=0, suite="ed25519", budgets=(10,), keep_attempts=False),
    )
    assert curve.seeds == tuple(seeds)
    assert curve.points[0].success_rate == 1.0
    with pytest.raises(ValueError):
        adaptive_attack_multi(AlwaysAllow, ())
