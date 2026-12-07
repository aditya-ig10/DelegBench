"""Tests for harness statistics: Wilson intervals, nearest-rank percentiles, bootstrap."""

from __future__ import annotations

import math
import statistics

import pytest

from delegbench.harness.stats import (
    WILSON_Z_95,
    bootstrap_ci,
    bootstrap_percentile_ci,
    latency_stats,
    na_rate,
    paired_bootstrap_diff,
    percentile_nearest_rank,
    rate_estimate,
    token_bytes_stats,
    wilson_interval,
)


def test_percentile_nearest_rank_uses_sorted_nearest_rank() -> None:
    samples = [5, 1, 3, 2, 4]
    assert percentile_nearest_rank(samples, 50.0) == 3.0
    assert percentile_nearest_rank(samples, 95.0) == 5.0
    assert percentile_nearest_rank(samples, 100.0) == 5.0
    assert percentile_nearest_rank(samples, 1.0) == 1.0
    assert percentile_nearest_rank([7], 99.0) == 7.0
    assert percentile_nearest_rank([10.5, 2.5], 50.0) == 2.5

    with pytest.raises(ValueError, match="at least one sample"):
        percentile_nearest_rank([], 50.0)
    for bad in (0.0, -1.0, 100.1, math.nan, math.inf):
        with pytest.raises(ValueError, match=r"\(0, 100\]"):
            percentile_nearest_rank([1], bad)


def test_wilson_interval_matches_reference_values() -> None:
    # Reference values computed from the closed-form Wilson score formula.
    low, high = wilson_interval(8, 10)
    assert low == pytest.approx(0.49016247153664183, rel=1e-12, abs=1e-12)
    assert high == pytest.approx(0.9433178485456247, rel=1e-12, abs=1e-12)

    low0, high0 = wilson_interval(0, 5)
    assert low0 == pytest.approx(0.0)
    assert high0 == pytest.approx(0.43448246478317476, rel=1e-12)

    low1, high1 = wilson_interval(5, 5)
    assert low1 == pytest.approx(0.5655175352168251, rel=1e-12)
    assert high1 == pytest.approx(1.0)

    low3, high3 = wilson_interval(1, 3)
    assert low3 == pytest.approx(0.06149194472039621, rel=1e-12)
    assert high3 == pytest.approx(0.7923403991979522, rel=1e-12)

    low100, high100 = wilson_interval(80, 100)
    assert low100 == pytest.approx(0.7111708344068411, rel=1e-12)
    assert high100 == pytest.approx(0.8666330666689676, rel=1e-12)


def test_wilson_interval_handles_na_and_rejects_invalid_inputs() -> None:
    assert wilson_interval(0, 0) == (None, None)
    assert wilson_interval(3, 10, z=WILSON_Z_95)[0] is not None

    with pytest.raises(ValueError, match="non-negative"):
        wilson_interval(-1, 5)
    with pytest.raises(ValueError, match="non-negative"):
        wilson_interval(1, -5)
    with pytest.raises(ValueError, match="cannot exceed"):
        wilson_interval(6, 5)
    for bad_z in (0.0, -1.0, math.nan, math.inf):
        with pytest.raises(ValueError, match="finite positive"):
            wilson_interval(1, 2, z=bad_z)


def test_rate_estimate_wilson_none_and_na() -> None:
    na = rate_estimate(0, 0)
    assert na == na_rate()
    assert na.rate is None
    assert na.ci_low is None and na.ci_high is None
    assert na.ci_method == "none"

    estimate = rate_estimate(8, 10)
    assert estimate.successes == 8
    assert estimate.trials == 10
    assert estimate.rate == pytest.approx(0.8)
    assert estimate.ci_method == "wilson"
    assert estimate.ci_low == pytest.approx(0.49016247153664183)
    assert estimate.ci_high == pytest.approx(0.9433178485456247)

    point_only = rate_estimate(2, 4, method="none")
    assert point_only.rate == pytest.approx(0.5)
    assert point_only.ci_low is None
    assert point_only.ci_high is None
    assert point_only.ci_method == "none"

    with pytest.raises(ValueError, match="between 0 and trials"):
        rate_estimate(5, 4)
    with pytest.raises(ValueError, match="between 0 and trials"):
        rate_estimate(-1, 4)
    with pytest.raises(ValueError, match="unknown"):
        rate_estimate(1, 2, method="bogus")


def test_bootstrap_ci_is_deterministic_bounded_and_honest_on_empty() -> None:
    assert bootstrap_ci([]) == (None, None)

    constant = [3.5] * 7
    assert bootstrap_ci(constant, iterations=64, seed=11) == (3.5, 3.5)

    samples = [1.0, 2.0, 5.0, 8.0, 13.0, 21.0, 34.0, 55.0]
    first = bootstrap_ci(samples, iterations=120, seed=42)
    second = bootstrap_ci(samples, iterations=120, seed=42)
    assert first == second
    low, high = first
    assert low is not None and high is not None
    assert low <= high
    assert min(samples) <= low <= max(samples)
    assert min(samples) <= high <= max(samples)

    mean_low, mean_high = bootstrap_ci(
        samples,
        statistics.fmean,
        confidence=0.9,
        iterations=120,
        seed=42,
    )
    assert mean_low is not None and mean_high is not None
    assert mean_low <= statistics.fmean(samples) <= mean_high
    assert mean_low <= mean_high

    # A different seed should normally produce a different percentile bootstrap draw.
    other = bootstrap_ci(samples, iterations=120, seed=43)
    assert other != first

    with pytest.raises(ValueError, match="iterations"):
        bootstrap_ci(samples, iterations=0)
    with pytest.raises(ValueError, match="confidence"):
        bootstrap_ci(samples, confidence=1.0)
    with pytest.raises(ValueError, match="finite"):
        bootstrap_ci([1.0, math.inf], iterations=2)


def test_bootstrap_ci_rejects_non_finite_statistic() -> None:
    def bad_statistic(samples: list[float]) -> float:
        return math.inf

    with pytest.raises(ValueError, match="non-finite"):
        bootstrap_ci([1.0, 2.0], bad_statistic, iterations=2)


def test_bootstrap_percentile_ci() -> None:
    assert bootstrap_percentile_ci([], 99.0) == (None, None)
    constant = [4.0] * 5
    assert bootstrap_percentile_ci(constant, 99.0, iterations=20) == (4.0, 4.0)
    samples = [float(value) for value in range(1, 41)]
    low, high = bootstrap_percentile_ci(samples, 90.0, iterations=100, seed=7)
    assert low is not None and high is not None
    assert low <= high
    assert 1.0 <= low <= 40.0
    assert 1.0 <= high <= 40.0


def test_latency_stats_reports_percentiles_and_bootstrap_p99_ci() -> None:
    samples = [100, 200, 300, 400, 500]
    result = latency_stats("ed25519", 2, samples, iterations=60, seed=9)
    assert result.suite == "ed25519"
    assert result.depth == 2
    assert result.n == 5
    assert result.p50_ns == 300.0
    assert result.p95_ns == 500.0
    assert result.p99_ns == 500.0
    assert result.p99_ci_low_ns is not None
    assert result.p99_ci_high_ns is not None
    assert 100.0 <= result.p99_ci_low_ns <= 500.0
    assert 100.0 <= result.p99_ci_high_ns <= 500.0
    assert result == latency_stats("ed25519", 2, samples, iterations=60, seed=9)

    with pytest.raises(ValueError, match="at least one sample"):
        latency_stats("ed25519", 0, [])


def test_token_bytes_stats_and_per_hop_delta() -> None:
    result = token_bytes_stats(
        "ed25519",
        2,
        [10, 20, 30, 40],
        previous_mean=20.0,
    )
    assert result.suite == "ed25519"
    assert result.depth == 2
    assert result.n == 4
    assert result.mean_bytes == pytest.approx(25.0)
    assert result.p50_bytes == 20.0
    assert result.p99_bytes == 40.0
    assert result.per_hop_delta_bytes == pytest.approx(5.0)

    first = token_bytes_stats("ed25519", 0, [10, 20])
    assert first.per_hop_delta_bytes is None
    assert first.mean_bytes == pytest.approx(15.0)

    with pytest.raises(ValueError, match="at least one sample"):
        token_bytes_stats("ed25519", 0, [])


def test_paired_bootstrap_diff_matches_mean_difference() -> None:
    left = [10.0, 12.0, 14.0, 16.0]
    right = [8.0, 9.0, 10.0, 11.0]
    observed, low, high = paired_bootstrap_diff(left, right, iterations=100, seed=3)
    assert observed == pytest.approx(3.5)
    assert low is not None and high is not None
    assert low <= high
    assert paired_bootstrap_diff([], []) == (None, None, None)

    with pytest.raises(ValueError, match="equal length"):
        paired_bootstrap_diff([1.0], [1.0, 2.0])
