"""Deterministic discrete-event engine with a stable priority queue and simulated clock.

Actions are ordered by ``(t_sim, schedule_order)``: earlier simulated time first, with FIFO
tie-breaking for equal timestamps so the event stream is fully reproducible for a seed.
"""

from __future__ import annotations

import heapq
import math
import random
from collections.abc import Callable, Mapping
from pathlib import Path
from types import TracebackType
from typing import TYPE_CHECKING

from contracts.enums import EventType
from contracts.models import Event

from .clock import SimClock
from .events import EventBus
from .json_types import JsonValue
from .network import NetworkConfig, NetworkModel, SimNetwork
from .rng import RngRegistry

if TYPE_CHECKING:
    from .actors import Actor

ActionCallback = Callable[[], None]


class _QueuedAction:
    __slots__ = ("callback", "cancelled", "executed", "name", "order", "t_sim")

    def __init__(
        self,
        t_sim: float,
        order: int,
        callback: ActionCallback,
        name: str | None,
    ) -> None:
        self.t_sim = t_sim
        self.order = order
        self.callback = callback
        self.name = name
        self.cancelled = False
        self.executed = False


class ScheduledHandle:
    """Handle for a scheduled action; exposes its time/order and allows cancellation."""

    __slots__ = ("_action",)

    def __init__(self, action: _QueuedAction) -> None:
        self._action = action

    @property
    def t_sim(self) -> float:
        return self._action.t_sim

    @property
    def order(self) -> int:
        return self._action.order

    @property
    def name(self) -> str | None:
        return self._action.name

    @property
    def cancelled(self) -> bool:
        return self._action.cancelled

    @property
    def executed(self) -> bool:
        return self._action.executed

    def cancel(self) -> None:
        """Cancel the action if it has not run yet; no-op once executed."""

        if not self._action.executed:
            self._action.cancelled = True


class SimEngine:
    """Discrete-event simulation engine.

    The engine owns the simulated clock, the priority queue, per-component RNG streams,
    the pluggable network model, the event bus and the actor registry. It never imports
    web or UI code and uses only stdlib plus ``contracts``.
    """

    def __init__(
        self,
        seed: int,
        *,
        run_id: str = "run",
        start_time: float = 0.0,
        network: NetworkModel | None = None,
        event_bus: EventBus | None = None,
        events_path: str | Path | None = None,
        capture_events: bool = False,
        auto_flush: bool = True,
    ) -> None:
        if not math.isfinite(start_time):
            raise ValueError("start_time must be finite")
        if event_bus is not None and events_path is not None:
            raise ValueError("events_path cannot be combined with an explicit event_bus")
        self._seed = int(seed)
        self._rng = RngRegistry(self._seed)
        if event_bus is not None:
            self._clock = event_bus.clock
            self._bus = event_bus
        else:
            self._clock = SimClock(start_time)
            self._bus = EventBus(
                run_id,
                clock=self._clock,
                path=events_path,
                capture=capture_events,
                auto_flush=auto_flush,
            )
        self._network: NetworkModel = (
            network
            if network is not None
            else SimNetwork(NetworkConfig(), rng=self._rng.stream("network"))
        )
        self._heap: list[tuple[float, int, _QueuedAction]] = []
        self._next_order = 0
        self._processed = 0
        self._processing = False
        self._actors: dict[str, Actor] = {}

    @property
    def seed(self) -> int:
        return self._seed

    @property
    def run_id(self) -> str:
        return self._bus.run_id

    @property
    def clock(self) -> SimClock:
        return self._clock

    @property
    def bus(self) -> EventBus:
        return self._bus

    @property
    def network(self) -> NetworkModel:
        return self._network

    @property
    def processed_count(self) -> int:
        return self._processed

    @property
    def pending_count(self) -> int:
        return sum(1 for _, _, action in self._heap if not action.cancelled)

    def now(self) -> float:
        """Current simulated time in seconds (engine clock, unskewed)."""

        return self._clock.now()

    def rng_stream(self, component: str, name: str = "") -> random.Random:
        """Return the deterministic RNG stream for a named component."""

        return self._rng.stream(component, name)

    def schedule_at(
        self,
        t_sim: float,
        callback: ActionCallback,
        *,
        name: str | None = None,
    ) -> ScheduledHandle:
        """Schedule ``callback`` to run at simulated time ``t_sim`` (FIFO tie-break)."""

        if not math.isfinite(t_sim):
            raise ValueError("t_sim must be finite")
        if t_sim < self._clock.now():
            raise ValueError(
                f"cannot schedule at {t_sim} which is before current time {self._clock.now()}"
            )
        action = _QueuedAction(t_sim=t_sim, order=self._next_order, callback=callback, name=name)
        self._next_order += 1
        heapq.heappush(self._heap, (t_sim, action.order, action))
        return ScheduledHandle(action)

    def schedule_in(
        self,
        delay_s: float,
        callback: ActionCallback,
        *,
        name: str | None = None,
    ) -> ScheduledHandle:
        """Schedule ``callback`` after a non-negative simulated delay."""

        if not math.isfinite(delay_s) or delay_s < 0:
            raise ValueError("delay_s must be finite and >= 0")
        return self.schedule_at(self._clock.now() + delay_s, callback, name=name)

    def schedule_emit(
        self,
        t_sim: float,
        event_type: EventType | str,
        actor: str,
        payload: Mapping[str, JsonValue] | None = None,
        *,
        name: str | None = None,
    ) -> ScheduledHandle:
        """Schedule an event emission at ``t_sim``."""

        payload_copy = dict(payload) if payload is not None else None

        def _emit() -> None:
            self.emit(event_type, actor, payload_copy)

        return self.schedule_at(t_sim, _emit, name=name)

    def schedule_emit_in(
        self,
        delay_s: float,
        event_type: EventType | str,
        actor: str,
        payload: Mapping[str, JsonValue] | None = None,
        *,
        name: str | None = None,
    ) -> ScheduledHandle:
        """Schedule an event emission after ``delay_s`` simulated seconds."""

        if not math.isfinite(delay_s) or delay_s < 0:
            raise ValueError("delay_s must be finite and >= 0")
        return self.schedule_emit(
            self._clock.now() + delay_s,
            event_type,
            actor,
            payload,
            name=name,
        )

    def emit(
        self,
        event_type: EventType | str,
        actor: str,
        payload: Mapping[str, JsonValue] | None = None,
    ) -> Event:
        """Emit an event at the current simulated time (wall time captured by the bus)."""

        return self._bus.emit(event_type, actor, payload, t_sim=self._clock.now())

    def _step(self, max_time: float | None) -> bool:
        while self._heap:
            t_sim, _order, action = self._heap[0]
            if action.cancelled:
                heapq.heappop(self._heap)
                continue
            if max_time is not None and t_sim > max_time:
                return False
            heapq.heappop(self._heap)
            self._clock.advance_to(t_sim)
            action.executed = True
            self._processed += 1
            action.callback()
            return True
        return False

    def run(self) -> int:
        """Process every queued action; returns the number of actions executed."""

        if self._processing:
            raise RuntimeError("nested run/run_until is not supported")
        self._processing = True
        try:
            count = 0
            while self._step(None):
                count += 1
            return count
        finally:
            self._processing = False

    def run_until(self, t_end: float) -> int:
        """Process actions due at or before ``t_end`` and advance the clock to ``t_end``."""

        if self._processing:
            raise RuntimeError("nested run/run_until is not supported")
        if not math.isfinite(t_end):
            raise ValueError("t_end must be finite")
        if t_end < self._clock.now():
            raise ValueError(f"t_end {t_end} is before current time {self._clock.now()}")
        self._processing = True
        try:
            count = 0
            while self._step(t_end):
                count += 1
            if t_end > self._clock.now():
                self._clock.advance_to(t_end)
            return count
        finally:
            self._processing = False

    def register_actor(self, actor: Actor) -> None:
        """Register an actor by id; duplicate ids are rejected."""

        existing = self._actors.get(actor.actor_id)
        if existing is not None and existing is not actor:
            raise ValueError(f"duplicate actor id {actor.actor_id!r}")
        self._actors[actor.actor_id] = actor

    def get_actor(self, actor_id: str) -> Actor:
        """Look up a registered actor by id."""

        try:
            return self._actors[actor_id]
        except KeyError as exc:
            raise KeyError(f"unknown actor {actor_id!r}") from exc

    @property
    def actor_ids(self) -> tuple[str, ...]:
        return tuple(self._actors)

    def close(self) -> None:
        self._bus.close()

    def __enter__(self) -> SimEngine:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()
