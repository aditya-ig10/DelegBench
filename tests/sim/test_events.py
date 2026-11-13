"""Event bus tests: contract validation, canonical NDJSON, fan-out, capture and guards."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from contracts.models import Event
from pydantic import ValidationError

from delegbench.sim import EventBus, SimClock, canonical_event_json


def test_emit_validates_contract_and_serializes_canonical_json(tmp_path: Path) -> None:
    path = tmp_path / "events.ndjson"
    clock = SimClock(3.0)
    bus = EventBus("run-1", clock=clock, path=path, capture=True)
    first = bus.emit("alert", "actor-a", {"z": 1, "a": {"y": True, "x": None}})
    second = bus.emit("decision", "gateway", {"allow": False, "nested": [1, 2]})
    bus.close()

    assert first.seq == 0
    assert second.seq == 1
    assert first.run_id == "run-1"
    assert first.t_sim == 3.0
    assert first.t_wall_ns >= 0
    assert bus.events == [first, second]
    assert bus.next_seq == 2
    assert bus.closed is True

    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    for line, event in zip(lines, (first, second), strict=True):
        assert line == canonical_event_json(event)
        parsed = Event.model_validate_json(line)
        assert parsed == event
        keys = list(json.loads(line).keys())
        assert keys == sorted(keys)


def test_payload_key_order_does_not_change_canonical_bytes(tmp_path: Path) -> None:
    path_a = tmp_path / "a.ndjson"
    path_b = tmp_path / "b.ndjson"
    clock = SimClock(0.0)
    bus_a = EventBus("run", clock=clock, path=path_a)
    bus_b = EventBus("run", clock=clock, path=path_b)
    bus_a.emit(
        "invoke",
        "actor",
        {"outer": {"b": 2, "a": 1}, "list": [{"y": 2, "x": 1}]},
        wall_ns=111,
    )
    bus_b.emit(
        "invoke",
        "actor",
        {"list": [{"x": 1, "y": 2}], "outer": {"a": 1, "b": 2}},
        wall_ns=111,
    )
    bus_a.close()
    bus_b.close()
    assert path_a.read_bytes() == path_b.read_bytes()


def test_canonical_event_json_can_strip_wall_clock() -> None:
    clock = SimClock(1.5)
    bus = EventBus("run", clock=clock, capture=True)
    event = bus.emit("run_started", "harness", {"seed": 5}, wall_ns=999)
    bus.close()
    with_wall = canonical_event_json(event)
    without_wall = canonical_event_json(event, include_wall_clock=False)
    assert '"t_wall_ns":999' in with_wall
    assert "t_wall_ns" not in without_wall
    assert json.loads(without_wall)["seq"] == 0


def test_subscribers_receive_in_order_and_unsubscribe() -> None:
    clock = SimClock(0.0)
    bus = EventBus("run", clock=clock)
    first_seen: list[int] = []
    second_seen: list[int] = []
    subscription = bus.subscribe(lambda event: first_seen.append(event.seq))
    bus.subscribe(lambda event: second_seen.append(event.seq))
    bus.emit("run_started", "harness", {})
    bus.emit("alert", "actor", {"message": "hello"})
    subscription.unsubscribe()
    assert subscription.active is False
    subscription.unsubscribe()
    bus.emit("run_finished", "harness", {})
    bus.close()
    assert first_seen == [0, 1]
    assert second_seen == [0, 1, 2]


def test_capture_is_optional_and_events_property_is_a_copy() -> None:
    bus = EventBus("run", clock=SimClock(0.0), capture=True)
    bus.emit("alert", "a", {})
    copied = bus.events
    copied.clear()
    assert len(bus.events) == 1
    bus.close()
    uncaptured = EventBus("run2", clock=SimClock(0.0))
    uncaptured.emit("alert", "a", {})
    assert uncaptured.events == []
    uncaptured.close()


def test_non_json_and_nan_payloads_rejected_without_advancing_seq(tmp_path: Path) -> None:
    path = tmp_path / "events.ndjson"
    bus = EventBus("run", clock=SimClock(0.0), path=path, capture=True)
    with pytest.raises(ValidationError):
        bus.emit("invoke", "a", {"blob": b"bytes"})  # type: ignore[dict-item]
    with pytest.raises(ValueError):
        bus.emit("invoke", "a", {"value": float("nan")})
    with pytest.raises(ValueError):
        bus.emit("not-a-type", "a", {})
    assert bus.next_seq == 0
    assert bus.events == []
    assert path.read_text(encoding="utf-8") == ""
    bus.emit("alert", "a", {"ok": True})
    assert bus.next_seq == 1
    bus.close()


def test_secret_shaped_payload_fields_rejected_recursively(tmp_path: Path) -> None:
    path = tmp_path / "events.ndjson"
    bus = EventBus("run", clock=SimClock(0.0), path=path, capture=True)
    bad_payloads: list[dict[str, object]] = [
        {"secret": "x"},
        {"private_key": "x"},
        {"nested": {"api_secret": "x"}},
        {"items": [{"sk": "x"}]},
        {"agent_sk": "x"},
    ]
    for payload in bad_payloads:
        with pytest.raises(ValueError, match="secret"):
            bus.emit("alert", "actor", payload)  # type: ignore[arg-type]
    assert bus.next_seq == 0
    assert path.read_text(encoding="utf-8") == ""
    bus.emit("alert", "actor", {"suite": "mldsa65", "reason_code": "ok"})
    bus.close()


def test_constructor_validation_flush_and_context_manager(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        EventBus("", clock=SimClock())
    path = tmp_path / "events.ndjson"
    with EventBus("run", clock=SimClock(), path=path, auto_flush=False) as bus:
        bus.emit("alert", "a", {"i": 1})
        bus.flush()
        assert len(path.read_text(encoding="utf-8").splitlines()) == 1
    assert bus.closed is True
    with pytest.raises(RuntimeError):
        bus.emit("alert", "a", {})
    with pytest.raises(RuntimeError):
        bus.subscribe(lambda event: None)


def test_emit_after_close_and_bad_actor_validation() -> None:
    bus = EventBus("run", clock=SimClock(0.0))
    with pytest.raises(ValueError):
        bus.emit("alert", "", {})
    bus.close()
    bus.close()
    with pytest.raises(RuntimeError):
        bus.emit("alert", "a", {})
