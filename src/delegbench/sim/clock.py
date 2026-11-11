"""Simulated clock, bounded clock-skew views and wall-clock capture helpers.

The sim clock is pure simulated time in seconds and has no wall-clock state. Wall-clock
nanoseconds are captured separately via ``time.perf_counter_ns()`` for latency and
provenance fields; those values are explicitly excluded from determinism comparisons.
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass
from typing import Protocol


class TimeSource(Protocol):
    """Anything that reports current simulated time in seconds."""

    def now(self) -> float: ...


def wall_clock_ns() -> int:
    """Capture a monotonic wall-clock reading in nanoseconds (never deterministic)."""

    return time.perf_counter_ns()


def wall_latency_ns(start_ns: int) -> int:
    """Return elapsed wall-clock nanoseconds since ``start_ns``."""

    return max(0, time.perf_counter_ns() - start_ns)


class SimClock:
    """Mutable, monotonic simulated clock measured in seconds."""

    __slots__ = ("_t",)

    def __init__(self, start_time: float = 0.0) -> None:
        if not math.isfinite(start_time):
            raise ValueError("start_time must be finite")
        self._t = float(start_time)

    def now(self) -> float:
        """Current simulated time in seconds."""

        return self._t

    def advance_to(self, t_sim: float) -> None:
        """Advance the clock to ``t_sim``. Time cannot move backwards."""

        if not math.isfinite(t_sim):
            raise ValueError("t_sim must be finite")
        if t_sim < self._t:
            raise ValueError(f"simulated time cannot move backwards ({t_sim} < {self._t})")
        self._t = float(t_sim)

    def advance_by(self, delta_s: float) -> float:
        """Advance the clock by a non-negative number of seconds and return the new time."""

        if not math.isfinite(delta_s) or delta_s < 0:
            raise ValueError("delta_s must be finite and >= 0")
        self._t += float(delta_s)
        return self._t


@dataclass(frozen=True, slots=True)
class ClockView:
    """A read-only, bounded, per-actor skewed view of a :class:`SimClock`.

    The same offset is applied consistently to every ``now()`` call. Offsets are bounded by
    ``max_skew_seconds`` so an injected skew cannot silently become unbounded.
    """

    base: SimClock
    skew_seconds: float = 0.0
    max_skew_seconds: float = 5.0

    def __post_init__(self) -> None:
        if not math.isfinite(self.skew_seconds):
            raise ValueError("skew_seconds must be finite")
        if not math.isfinite(self.max_skew_seconds) or self.max_skew_seconds < 0:
            raise ValueError("max_skew_seconds must be finite and >= 0")
        if abs(self.skew_seconds) > self.max_skew_seconds:
            raise ValueError(
                f"clock skew {self.skew_seconds}s exceeds bound +/-{self.max_skew_seconds}s"
            )

    def now(self) -> float:
        """Simulated time as seen through this skewed view."""

        return self.base.now() + self.skew_seconds

    def base_now(self) -> float:
        """Unskewed engine time."""

        return self.base.now()

    def with_skew(self, skew_seconds: float) -> ClockView:
        """Return a new bounded view with a different offset."""

        return ClockView(
            base=self.base,
            skew_seconds=skew_seconds,
            max_skew_seconds=self.max_skew_seconds,
        )
