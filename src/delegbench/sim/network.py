"""Pluggable deterministic network models: latency, jitter, bandwidth and outages.

A network model answers one question: given a message from ``src`` to ``dst`` sent at
simulated time ``now``, what happens? It returns a :class:`Transmission` describing either a
drop or a deterministic delay/arrival time. The engine schedules deliveries using that
arrival time. Models are pure with respect to simulated state; all jitter comes from an
injected seeded RNG stream.
"""

from __future__ import annotations

import math
import random
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import StrEnum


class OutagePolicy(StrEnum):
    """How a model handles messages sent during a partition or offline window."""

    DROP = "drop"
    DEFER = "defer"


@dataclass(frozen=True, slots=True)
class LinkProfile:
    """Delay characteristics of a directed link."""

    latency_s: float = 0.0
    jitter_s: float = 0.0
    bandwidth_bps: float | None = None

    def __post_init__(self) -> None:
        if not math.isfinite(self.latency_s) or self.latency_s < 0:
            raise ValueError("latency_s must be finite and >= 0")
        if not math.isfinite(self.jitter_s) or self.jitter_s < 0:
            raise ValueError("jitter_s must be finite and >= 0")
        if self.bandwidth_bps is not None and (
            not math.isfinite(self.bandwidth_bps) or self.bandwidth_bps <= 0
        ):
            raise ValueError("bandwidth_bps must be finite and > 0 when set")


@dataclass(frozen=True, slots=True)
class PartitionWindow:
    """Traffic between ``a`` and ``b`` is blocked during ``[start_s, end_s)``.

    ``b=None`` isolates node ``a`` from every other node. Unless ``directed`` is true the
    partition is symmetric. ``directed=True`` only blocks ``a -> b``.
    """

    a: str
    b: str | None
    start_s: float
    end_s: float
    directed: bool = False

    def __post_init__(self) -> None:
        if not self.a:
            raise ValueError("partition endpoint a must be non-empty")
        if self.b is not None and not self.b:
            raise ValueError("partition endpoint b must be non-empty or None")
        if not math.isfinite(self.start_s) or not math.isfinite(self.end_s):
            raise ValueError("partition window bounds must be finite")
        if self.end_s < self.start_s:
            raise ValueError("partition window end_s must be >= start_s")

    def blocks(self, src: str, dst: str, t_sim: float) -> bool:
        """True if this window blocks ``src -> dst`` at ``t_sim``."""

        if not (self.start_s <= t_sim < self.end_s):
            return False
        if self.b is None:
            return src == self.a or dst == self.a
        if self.directed:
            return src == self.a and dst == self.b
        return (src == self.a and dst == self.b) or (src == self.b and dst == self.a)


@dataclass(frozen=True, slots=True)
class OfflineWindow:
    """Node ``node`` is offline (unreachable in both directions) during ``[start_s, end_s)``."""

    node: str
    start_s: float
    end_s: float

    def __post_init__(self) -> None:
        if not self.node:
            raise ValueError("offline window node must be non-empty")
        if not math.isfinite(self.start_s) or not math.isfinite(self.end_s):
            raise ValueError("offline window bounds must be finite")
        if self.end_s < self.start_s:
            raise ValueError("offline window end_s must be >= start_s")

    def blocks(self, src: str, dst: str, t_sim: float) -> bool:
        """True if this window blocks traffic to or from ``node`` at ``t_sim``."""

        if not (self.start_s <= t_sim < self.end_s):
            return False
        return src == self.node or dst == self.node


@dataclass(frozen=True, slots=True)
class Transmission:
    """Outcome of planning one message transmission.

    ``dropped=True`` implies ``arrival_time``/``delay_s`` are ``None``. For a delivered
    message, ``delay_s`` is total time from send to arrival, ``waited_s`` is the portion
    spent waiting for a deferred outage to end, and ``outage`` names the outage kind that
    affected it (``"partition"`` or ``"offline"``) or ``None``.
    """

    dropped: bool
    delay_s: float | None
    arrival_time: float | None
    outage: str | None = None
    waited_s: float = 0.0

    def __post_init__(self) -> None:
        if self.dropped:
            if self.delay_s is not None or self.arrival_time is not None:
                raise ValueError("dropped transmission cannot have delay or arrival time")
        else:
            if self.delay_s is None or self.arrival_time is None:
                raise ValueError("delivered transmission requires delay and arrival time")
            if self.delay_s < 0 or self.waited_s < 0 or self.waited_s > self.delay_s + 1e-12:
                raise ValueError("invalid transmission timing")


@dataclass(frozen=True, slots=True)
class NetworkConfig:
    """Configuration for :class:`SimNetwork`."""

    default_profile: LinkProfile = field(default_factory=LinkProfile)
    link_profiles: dict[tuple[str, str], LinkProfile] = field(default_factory=dict)
    partitions: tuple[PartitionWindow, ...] = ()
    offline_windows: tuple[OfflineWindow, ...] = ()
    outage_policy: OutagePolicy = OutagePolicy.DROP


class NetworkModel(ABC):
    """Interface for pluggable network models consumed by the sim engine."""

    @abstractmethod
    def transmit(
        self,
        src: str,
        dst: str,
        *,
        now: float,
        size_bytes: int = 0,
    ) -> Transmission:
        """Plan delivery of a message sent at simulated time ``now``."""


class NullNetwork(NetworkModel):
    """Zero-latency, always-delivering network (useful for isolation tests)."""

    def transmit(
        self,
        src: str,
        dst: str,
        *,
        now: float,
        size_bytes: int = 0,
    ) -> Transmission:
        return Transmission(dropped=False, delay_s=0.0, arrival_time=now)


class SimNetwork(NetworkModel):
    """Deterministic parametric network with jitter, bandwidth and outage windows."""

    def __init__(
        self,
        config: NetworkConfig | None = None,
        *,
        rng: random.Random | None = None,
    ) -> None:
        cfg = config if config is not None else NetworkConfig()
        profiles = [cfg.default_profile, *cfg.link_profiles.values()]
        if any(profile.jitter_s > 0 for profile in profiles) and rng is None:
            raise ValueError("network jitter requires a seeded rng stream")
        self._default_profile = cfg.default_profile
        self._link_profiles = dict(cfg.link_profiles)
        self._partitions: list[PartitionWindow] = list(cfg.partitions)
        self._offline_windows: list[OfflineWindow] = list(cfg.offline_windows)
        self._outage_policy = cfg.outage_policy
        self._rng = rng if rng is not None else random.Random(0)

    def add_partition(
        self,
        a: str,
        b: str | None,
        start_s: float,
        end_s: float,
        *,
        directed: bool = False,
    ) -> PartitionWindow:
        """Register a partition window at runtime."""

        window = PartitionWindow(a=a, b=b, start_s=start_s, end_s=end_s, directed=directed)
        self._partitions.append(window)
        return window

    def add_offline_window(self, node: str, start_s: float, end_s: float) -> OfflineWindow:
        """Register an offline window at runtime."""

        window = OfflineWindow(node=node, start_s=start_s, end_s=end_s)
        self._offline_windows.append(window)
        return window

    def _profile_for(self, src: str, dst: str) -> LinkProfile:
        return self._link_profiles.get((src, dst), self._default_profile)

    def _active_blockers(self, src: str, dst: str, t_sim: float) -> list[tuple[str, float]]:
        blockers: list[tuple[str, float]] = []
        for window in self._partitions:
            if window.blocks(src, dst, t_sim):
                blockers.append(("partition", window.end_s))
        for offline in self._offline_windows:
            if offline.blocks(src, dst, t_sim):
                blockers.append(("offline", offline.end_s))
        return blockers

    def _outage(self, src: str, dst: str, now: float) -> tuple[str | None, float]:
        """Return (outage kind, wait seconds). After waiting, no outage blocks the link."""

        blockers = self._active_blockers(src, dst, now)
        if not blockers:
            return None, 0.0
        first_kind = blockers[0][0]
        if self._outage_policy is OutagePolicy.DROP:
            return first_kind, 0.0
        current = max(end for _, end in blockers)
        limit = len(self._partitions) + len(self._offline_windows) + 1
        iterations = 0
        while True:
            iterations += 1
            if iterations > limit:
                raise RuntimeError("overlapping outage windows did not converge")
            blockers = self._active_blockers(src, dst, current)
            if not blockers:
                break
            current = max(current, max(end for _, end in blockers))
        return first_kind, max(0.0, current - now)

    def _base_delay(self, profile: LinkProfile, size_bytes: int) -> float:
        jitter = 0.0
        if profile.jitter_s > 0:
            jitter = self._rng.uniform(-profile.jitter_s, profile.jitter_s)
        delay = profile.latency_s + jitter
        if profile.bandwidth_bps is not None and size_bytes > 0:
            delay += size_bytes * 8.0 / profile.bandwidth_bps
        return max(0.0, delay)

    def transmit(
        self,
        src: str,
        dst: str,
        *,
        now: float,
        size_bytes: int = 0,
    ) -> Transmission:
        if size_bytes < 0:
            raise ValueError("size_bytes must be >= 0")
        if not math.isfinite(now):
            raise ValueError("now must be finite")
        outage, waited_s = self._outage(src, dst, now)
        if outage is not None and self._outage_policy is OutagePolicy.DROP:
            return Transmission(dropped=True, delay_s=None, arrival_time=None, outage=outage)
        profile = self._profile_for(src, dst)
        delay = waited_s + self._base_delay(profile, size_bytes)
        return Transmission(
            dropped=False,
            delay_s=delay,
            arrival_time=now + delay,
            outage=outage,
            waited_s=waited_s,
        )
