"""Clock and clock-skew tests."""

from __future__ import annotations

import pytest

from delegbench.sim import (
    AgentActor,
    ClockView,
    SimClock,
    SimEngine,
    wall_clock_ns,
    wall_latency_ns,
)


def test_sim_clock_is_monotonic() -> None:
    clock = SimClock(2.0)
    assert clock.now() == 2.0
    clock.advance_to(2.0)
    clock.advance_to(3.5)
    assert clock.now() == 3.5
    assert clock.advance_by(0.5) == 4.0
    with pytest.raises(ValueError):
        clock.advance_to(3.9)
    with pytest.raises(ValueError):
        clock.advance_by(-0.1)
    with pytest.raises(ValueError):
        SimClock(float("nan"))
    with pytest.raises(ValueError):
        clock.advance_to(float("inf"))


def test_wall_clock_helpers_non_negative() -> None:
    start = wall_clock_ns()
    elapsed = wall_latency_ns(start)
    assert isinstance(start, int)
    assert start >= 0
    assert elapsed >= 0


def test_clock_view_applies_consistent_bounded_skew() -> None:
    clock = SimClock(10.0)
    view = ClockView(base=clock, skew_seconds=2.5, max_skew_seconds=5.0)
    assert view.now() == 12.5
    clock.advance_to(11.0)
    assert view.now() == 13.5
    assert view.base_now() == 11.0
    assert view.skew_seconds == 2.5

    negative = view.with_skew(-3.0)
    assert negative.now() == 8.0
    assert view.now() == 13.5

    with pytest.raises(ValueError):
        ClockView(base=clock, skew_seconds=5.01, max_skew_seconds=5.0)
    with pytest.raises(ValueError):
        ClockView(base=clock, skew_seconds=-5.01, max_skew_seconds=5.0)
    with pytest.raises(ValueError):
        ClockView(base=clock, skew_seconds=float("nan"), max_skew_seconds=5.0)
    with pytest.raises(ValueError):
        ClockView(base=clock, skew_seconds=0.0, max_skew_seconds=-1.0)
    with pytest.raises(ValueError):
        view.with_skew(6.0)


def test_actor_skew_is_per_actor_and_events_use_true_time() -> None:
    engine = SimEngine(seed=1, capture_events=True)
    early = AgentActor("early", engine, clock_skew_s=2.0)
    late = AgentActor("late", engine, clock_skew_s=-3.0, max_skew_s=5.0)
    assert early.clock.now() == engine.clock.now() + 2.0
    assert late.clock.now() == engine.clock.now() - 3.0
    engine.schedule_at(
        10.0,
        lambda: (
            early.emit("alert", {"observed": early.now()}),
            late.emit("alert", {"observed": late.now()}),
        ),
    )
    engine.run()
    events = engine.bus.events
    assert [event.t_sim for event in events] == [10.0, 10.0]
    assert [event.payload["observed"] for event in events] == [12.0, 7.0]

    early.set_clock_skew(-1.0)
    assert early.now() == 9.0
    with pytest.raises(ValueError):
        early.set_clock_skew(6.0)
    assert early.now() == 9.0

    with pytest.raises(ValueError):
        AgentActor("bad", engine, clock_skew_s=10.0, max_skew_s=5.0)
