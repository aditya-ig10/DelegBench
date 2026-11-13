"""Engine tests: priority ordering, tie-breaks, cancellation, run_until and emission."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from contracts.models import Event

from delegbench.sim import (
    EventBus,
    NullNetwork,
    ScheduledHandle,
    SimClock,
    SimEngine,
)


def test_priority_queue_orders_by_time_then_insertion() -> None:
    engine = SimEngine(seed=7)
    ran: list[str] = []
    engine.schedule_at(1.0, lambda: ran.append("t1-first"))
    engine.schedule_at(0.5, lambda: ran.append("t0.5"))
    engine.schedule_at(1.0, lambda: ran.append("t1-second"))
    engine.schedule_at(0.25, lambda: ran.append("t0.25"))
    executed = engine.run()
    assert executed == 4
    assert ran == ["t0.25", "t0.5", "t1-first", "t1-second"]


def test_same_timestamp_scheduling_during_callback_goes_after_queued() -> None:
    engine = SimEngine(seed=0)
    ran: list[str] = []

    def first() -> None:
        ran.append("first")
        engine.schedule_at(2.0, lambda: ran.append("late-same-time"))

    engine.schedule_at(2.0, first)
    engine.schedule_at(2.0, lambda: ran.append("second"))
    engine.run()
    assert ran == ["first", "second", "late-same-time"]


def test_cancellation_and_pending_count() -> None:
    engine = SimEngine(seed=0)
    ran: list[str] = []
    handle = engine.schedule_at(1.0, lambda: ran.append("cancelled"))
    kept = engine.schedule_at(2.0, lambda: ran.append("kept"))
    assert isinstance(handle, ScheduledHandle)
    assert engine.pending_count == 2
    handle.cancel()
    assert handle.cancelled is True
    assert handle.t_sim == 1.0
    assert handle.order == 0
    assert engine.pending_count == 1
    engine.run()
    assert ran == ["kept"]
    assert handle.executed is False
    assert kept.executed is True
    handle.cancel()
    assert handle.cancelled is True


def test_scheduling_in_past_or_negative_rejected() -> None:
    engine = SimEngine(seed=0)
    engine.schedule_at(5.0, lambda: None)
    engine.run_until(5.0)
    with pytest.raises(ValueError):
        engine.schedule_at(4.9, lambda: None)
    with pytest.raises(ValueError):
        engine.schedule_in(-0.1, lambda: None)
    with pytest.raises(ValueError):
        engine.schedule_at(float("nan"), lambda: None)
    with pytest.raises(ValueError):
        engine.schedule_in(float("inf"), lambda: None)


def test_run_until_inclusive_and_advances_clock() -> None:
    engine = SimEngine(seed=3, start_time=1.0)
    ran: list[float] = []

    def record() -> None:
        ran.append(engine.now())

    engine.schedule_at(2.0, record)
    engine.schedule_at(3.0, record)
    engine.schedule_at(4.0, record)
    count = engine.run_until(3.0)
    assert count == 2
    assert ran == [2.0, 3.0]
    assert engine.now() == 3.0
    assert engine.pending_count == 1
    engine.run_until(3.5)
    assert engine.now() == 3.5
    assert ran == [2.0, 3.0]
    engine.run()
    assert ran == [2.0, 3.0, 4.0]
    assert engine.now() == 4.0
    with pytest.raises(ValueError):
        engine.run_until(3.0)
    with pytest.raises(ValueError):
        engine.run_until(float("nan"))


def test_schedule_emit_and_monotonic_seq(tmp_path: Path) -> None:
    path = tmp_path / "events.ndjson"
    engine = SimEngine(seed=5, run_id="run-emit", events_path=path, capture_events=True)
    engine.schedule_emit(1.0, "invoke", "agent-a", {"z": 1})
    engine.schedule_emit(0.5, "decision", "gateway", {"allow": True})
    engine.schedule_emit_in(0.75, "alert", "agent-a", {"nested": {"b": 2, "a": 1}})
    engine.run()
    events = engine.bus.events
    assert [event.seq for event in events] == [0, 1, 2]
    assert [event.type for event in events] == ["decision", "alert", "invoke"]
    assert [event.t_sim for event in events] == [0.5, 0.75, 1.0]
    assert all(event.run_id == "run-emit" for event in events)
    assert all(event.t_wall_ns >= 0 for event in events)
    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3
    for index, line in enumerate(lines):
        parsed = Event.model_validate_json(line)
        assert parsed.seq == index
        assert json.loads(line) == parsed.model_dump(mode="json")
    engine.close()


def test_engine_uses_supplied_bus_and_rejects_conflicting_path() -> None:
    clock = SimClock(10.0)
    bus = EventBus("run-bus", clock=clock, capture=True)
    engine = SimEngine(seed=1, event_bus=bus)
    assert engine.clock is clock
    assert engine.run_id == "run-bus"
    engine.emit("run_started", "harness", {"ok": True})
    assert [event.type for event in bus.events] == ["run_started"]
    with pytest.raises(ValueError):
        SimEngine(seed=1, event_bus=bus, events_path="/tmp/unused.ndjson")
    engine.close()


def test_nested_run_rejected() -> None:
    engine = SimEngine(seed=0)
    errors: list[type[BaseException]] = []

    def nested() -> None:
        try:
            engine.run()
        except BaseException as exc:
            errors.append(type(exc))

    engine.schedule_at(1.0, nested)
    engine.run()
    assert errors == [RuntimeError]


def test_engine_defaults_and_null_network() -> None:
    engine = SimEngine(seed=9, network=NullNetwork())
    assert engine.seed == 9
    assert engine.processed_count == 0
    assert engine.actor_ids == ()
    engine.emit("alert", "tester", {"message": "hello"})
    assert engine.bus.events == []
    engine.close()
    with pytest.raises(ValueError):
        SimEngine(seed=0).emit("not-an-event-type", "a")
