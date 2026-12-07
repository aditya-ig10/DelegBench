"""Statistical helpers for DelegBench metrics (N13).

All confidence intervals are deterministic given a seed. Detection and false
denial rates use Wilson score intervals; latency p99 intervals use a seeded
percentile bootstrap. Percentiles use the nearest-rank definition shared with
the PQC benchmark module.
"""

from __future__ import annotations

import math
import random
import statistics
from collections.abc import Callable, Sequence
from typing import TypeVar

from contracts.results import LatencyByDepth, RateEstimate, TokenBytesByDepth

T = TypeVar("T")

#: Two-sided 95% normal quantile used by the Wilson score interval.
WILSON_Z_95 = 1.959963984540054
DEFAULT_BOOTSTRAP_ITERATIONS = 400
DEFAULT_BOOTSTRAP_SEED = 0


def percentile_nearest_rank(samples: Sequence[int | float], percentile: float) -> float:
    """Return the nearest-rank percentile (``percentile`` in ``(0, 100]``)."""

    if not samples:
        raise ValueError("percentile requires at least one sample")
    if not 0.0 < percentile <= 100.0:
        raise ValueError("percentile must be in (0, 100]")
    ordered = sorted(float(sample) for sample in samples)
    rank = math.ceil(percentile / 100.0 * len(ordered))
    index = min(len(ordered) - 1, max(0, rank - 1))
    return ordered[index]


def wilson_interval(
    successes: int,
    trials: int,
    *,
    z: float = WILSON_Z_95,
) -> tuple[float | None, float | None]:
    """Return the Wilson score interval for ``successes / trials``.

    ``trials == 0`` is N/A and returns ``(None, None)`` rather than pretending
    the rate is zero or one.
    """

    if successes < 0 or trials < 0:
        raise ValueError("successes and trials must be non-negative")
    if successes > trials:
        raise ValueError("successes cannot exceed trials")
    if trials == 0:
        return None, None
    if not math.isfinite(z) or z <= 0:
        raise ValueError("z must be a finite positive number")
    p = successes / trials
    n = float(trials)
    z2 = z * z
    denominator = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denominator
    margin = z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n) / denominator
    return max(0.0, center - margin), min(1.0, center + margin)


def na_rate() -> RateEstimate:
    """Return the canonical N/A rate estimate (``rate=None``, no interval)."""

    return RateEstimate(
        successes=0,
        trials=0,
        rate=None,
        ci_low=None,
        ci_high=None,
        ci_method="none",
    )


def rate_estimate(
    successes: int,
    trials: int,
    *,
    method: str = "wilson",
    z: float = WILSON_Z_95,
) -> RateEstimate:
    """Build a contract ``RateEstimate``.

    ``trials == 0`` always yields the explicit N/A estimate. The default
    detection/false-denial interval is Wilson; ``method="none"`` returns the
    point estimate with no interval.
    """

    if trials == 0:
        return na_rate()
    if not 0 <= successes <= trials:
        raise ValueError("successes must be between 0 and trials")
    rate = successes / trials
    if method == "wilson":
        low, high = wilson_interval(successes, trials, z=z)
        return RateEstimate(
            successes=successes,
            trials=trials,
            rate=rate,
            ci_low=low,
            ci_high=high,
            ci_method="wilson",
        )
    if method == "none":
        return RateEstimate(
            successes=successes,
            trials=trials,
            rate=rate,
            ci_low=None,
            ci_high=None,
            ci_method="none",
        )
    raise ValueError(f"unknown rate estimate method {method!r}")


def bootstrap_ci(
    samples: Sequence[float],
    statistic: Callable[[Sequence[float]], float] = statistics.median,
    *,
    confidence: float = 0.95,
    iterations: int = DEFAULT_BOOTSTRAP_ITERATIONS,
    seed: int = DEFAULT_BOOTSTRAP_SEED,
) -> tuple[float | None, float | None]:
    """Percentile bootstrap confidence interval for a sample statistic.

    Resampling is deterministic for a fixed ``samples`` sequence and ``seed``.
    Returns ``(None, None)`` for an empty sample, never a fabricated interval.
    """

    if iterations < 1:
        raise ValueError("iterations must be >= 1")
    if not 0.0 < confidence < 1.0:
        raise ValueError("confidence must be between 0 and 1")
    if not samples:
        return None, None
    values = [float(sample) for sample in samples]
    if any(not math.isfinite(value) for value in values):
        raise ValueError("bootstrap samples must be finite")
    n = len(values)
    rng = random.Random(seed)
    estimates: list[float] = []
    for _ in range(iterations):
        resample = [values[rng.randrange(n)] for _ in range(n)]
        estimate = float(statistic(resample))
        if not math.isfinite(estimate):
            raise ValueError("bootstrap statistic returned a non-finite value")
        estimates.append(estimate)
    alpha = 1.0 - confidence
    low = percentile_nearest_rank(estimates, alpha / 2.0 * 100.0)
    high = percentile_nearest_rank(estimates, (1.0 - alpha / 2.0) * 100.0)
    return low, high


def bootstrap_percentile_ci(
    samples: Sequence[float],
    percentile: float,
    *,
    confidence: float = 0.95,
    iterations: int = DEFAULT_BOOTSTRAP_ITERATIONS,
    seed: int = DEFAULT_BOOTSTRAP_SEED,
) -> tuple[float | None, float | None]:
    """Bootstrap CI for a nearest-rank percentile of ``samples``."""

    return bootstrap_ci(
        samples,
        lambda resample: percentile_nearest_rank(resample, percentile),
        confidence=confidence,
        iterations=iterations,
        seed=seed,
    )


def latency_stats(
    suite: str,
    depth: int,
    samples: Sequence[int],
    *,
    iterations: int = DEFAULT_BOOTSTRAP_ITERATIONS,
    seed: int = DEFAULT_BOOTSTRAP_SEED,
) -> LatencyByDepth:
    """Build latency percentiles and a bootstrap p99 interval for one group."""

    if not samples:
        raise ValueError("latency_stats requires at least one sample")
    values = [float(max(0, sample)) for sample in samples]
    low, high = bootstrap_percentile_ci(
        values,
        99.0,
        iterations=iterations,
        seed=seed,
    )
    return LatencyByDepth(
        suite=suite,
        depth=depth,
        n=len(values),
        p50_ns=percentile_nearest_rank(values, 50.0),
        p95_ns=percentile_nearest_rank(values, 95.0),
        p99_ns=percentile_nearest_rank(values, 99.0),
        p99_ci_low_ns=low,
        p99_ci_high_ns=high,
    )


def token_bytes_stats(
    suite: str,
    depth: int,
    samples: Sequence[int],
    *,
    previous_mean: float | None = None,
) -> TokenBytesByDepth:
    """Build token-size summary for one suite/depth group."""

    if not samples:
        raise ValueError("token_bytes_stats requires at least one sample")
    values = [float(max(0, sample)) for sample in samples]
    mean_bytes = float(sum(values)) / len(values)
    delta = None if previous_mean is None else mean_bytes - previous_mean
    return TokenBytesByDepth(
        suite=suite,
        depth=depth,
        n=len(values),
        mean_bytes=mean_bytes,
        p50_bytes=percentile_nearest_rank(values, 50.0),
        p99_bytes=percentile_nearest_rank(values, 99.0),
        per_hop_delta_bytes=delta,
    )


def paired_bootstrap_diff(
    left: Sequence[float],
    right: Sequence[float],
    *,
    iterations: int = DEFAULT_BOOTSTRAP_ITERATIONS,
    seed: int = DEFAULT_BOOTSTRAP_SEED,
    confidence: float = 0.95,
) -> tuple[float | None, float | None, float | None]:
    """Paired bootstrap of ``mean(left) - mean(right)`` over matched seeds.

    Returns ``(observed_difference, ci_low, ci_high)``; empty inputs return
    ``(None, None, None)``.
    """

    if len(left) != len(right):
        raise ValueError("paired samples must have equal length")
    if not left:
        return None, None, None
    differences = [float(a) - float(b) for a, b in zip(left, right, strict=True)]
    observed = sum(differences) / len(differences)
    low, high = bootstrap_ci(
        differences,
        statistics.fmean,
        confidence=confidence,
        iterations=iterations,
        seed=seed,
    )
    return observed, low, high
