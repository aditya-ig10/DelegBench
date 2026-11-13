"""10k-event throughput test for the discrete-event engine and NDJSON event bus."""

from __future__ import annotations

import time
from pathlib import Path

from delegbench.sim import SimEngine

EVENT_COUNT = 10_000
MIN_EVENTS_PER_SECOND = 1_000.0


def test_ten_thousand_event_throughput(tmp_path: Path) -> None:
    path = tmp_path / "throughput.ndjson"
    engine = SimEngine(
        seed=17,
        run_id="throughput",
        events_path=path,
        capture_events=True,
        auto_flush=False,
    )
    for index in range(EVENT_COUNT):
        engine.schedule_emit(index * 0.001, "alert", "load", {"i": index})

    start_ns = time.perf_counter_ns()
    processed = engine.run()
    elapsed_ns = time.perf_counter_ns() - start_ns
    engine.close()

    elapsed_s = elapsed_ns / 1_000_000_000
    events_per_second = EVENT_COUNT / elapsed_s
    print(
        f"throughput: {EVENT_COUNT} events in {elapsed_s:.4f}s = {events_per_second:,.0f} events/s"
    )

    assert processed == EVENT_COUNT
    assert len(engine.bus.events) == EVENT_COUNT
    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == EVENT_COUNT
    assert events_per_second >= MIN_EVENTS_PER_SECOND
