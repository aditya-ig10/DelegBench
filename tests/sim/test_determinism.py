"""Determinism tests: identical seeds must yield byte-identical event streams."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

from contracts.enums import Action, EventType
from contracts.models import Decision, Event

from delegbench.sim import (
    AgentActor,
    GatewayActor,
    LinkProfile,
    Message,
    MockA2AHop,
    MockMCPServer,
    NetworkConfig,
    SimEngine,
    SimNetwork,
    canonical_event_json,
    derive_rng,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def _decider(message: Message) -> Decision:
    resource = message.payload.get("resource")
    allowed = resource == "/allowed"
    return Decision(
        allow=allowed,
        reason_code="ok" if allowed else "denied",
        trace=["scope_check", f"allow={allowed}"],
    )


def run_scenario(seed: int, events_path: Path) -> dict[str, object]:
    network = SimNetwork(
        NetworkConfig(
            default_profile=LinkProfile(
                latency_s=0.02,
                jitter_s=0.005,
                bandwidth_bps=2_000_000,
            )
        ),
        rng=derive_rng(seed, "network"),
    )
    engine = SimEngine(
        seed,
        run_id=f"det-{seed}",
        events_path=events_path,
        network=network,
        capture_events=True,
    )
    rng = engine.rng_stream("workload")
    alice = AgentActor("alice", engine, role="planner", clock_skew_s=0.25)
    bob = AgentActor("bob", engine, role="worker", clock_skew_s=-0.1)
    gateway = GatewayActor("gateway", engine, decider=_decider)
    mcp = MockMCPServer("mcp", engine)
    mcp.register_tool("lookup", lambda arguments: int(arguments.get("n", 0)) * 2)
    hop = MockA2AHop("hop", engine, max_hops=4)
    received: list[dict[str, object]] = []
    bob.on("a2a_delegation", lambda message: received.append(dict(message.payload)))

    def on_mcp_result(message: Message) -> None:
        payload = message.payload
        if payload.get("ok") is not True:
            return
        alice.send(
            hop,
            "a2a_delegate",
            {
                "target": "bob",
                "delegation": {
                    "call_id": payload.get("call_id"),
                    "result": payload.get("result"),
                },
                "summary": f"mcp-{payload.get('call_id')}",
            },
        )

    alice.on("mcp_result", on_mcp_result)
    engine.emit(EventType.RUN_STARTED, "harness", {"seed": seed})

    tasks: list[tuple[float, str, int]] = []
    for _ in range(24):
        delay = rng.uniform(0.01, 0.2)
        resource = "/allowed" if rng.random() < 0.5 else "/denied"
        value = rng.randint(0, 1_000_000)
        tasks.append((delay, resource, value))
    for index, (delay, resource, value) in enumerate(tasks):

        def action(i: int = index, res: str = resource, val: int = value) -> None:
            alice.emit(
                EventType.ALERT,
                {"kind": "tick", "observed_t": alice.now(), "rand": val},
            )
            alice.invoke(
                gateway,
                f"req-{i}",
                res,
                Action.READ,
                args={"i": i, "rand": val},
            )

        alice.schedule_in(delay, action, name=f"task-{index}")

    for index in range(4):
        call_delay = rng.uniform(0.01, 0.15)
        tool = "lookup" if index < 3 else "missing_tool"

        def call(i: int = index, name: str = tool) -> None:
            alice.send(
                mcp,
                "mcp_call",
                {"call_id": f"c{i}", "tool": name, "arguments": {"n": i + 1}},
            )

        alice.schedule_in(call_delay, call, name=f"mcp-{index}")

    engine.run()
    engine.emit(EventType.RUN_FINISHED, "harness", {"received": len(received)})
    engine.close()
    return {"received": received, "events": engine.bus.events}


def strip_wall_clock(path: Path) -> bytes:
    lines: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        record = json.loads(line)
        assert "t_wall_ns" in record
        record.pop("t_wall_ns")
        lines.append(json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False))
    return ("\n".join(lines) + "\n").encode("utf-8")


def test_same_seed_byte_identical_after_stripping_wall_clock(tmp_path: Path) -> None:
    first_path = tmp_path / "first.ndjson"
    second_path = tmp_path / "second.ndjson"
    first = run_scenario(1234, first_path)
    second = run_scenario(1234, second_path)

    stripped_first = strip_wall_clock(first_path)
    stripped_second = strip_wall_clock(second_path)
    assert stripped_first == stripped_second
    assert hashlib.sha256(stripped_first).hexdigest() == hashlib.sha256(stripped_second).hexdigest()
    assert first["received"] == second["received"]
    assert len(first["received"]) == 3

    raw_lines = first_path.read_text(encoding="utf-8").splitlines()
    assert len(raw_lines) > 50
    for index, line in enumerate(raw_lines):
        event = Event.model_validate_json(line)
        assert event.seq == index
        assert event.run_id == "det-1234"
        assert line == canonical_event_json(event)

    second_lines = second_path.read_text(encoding="utf-8").splitlines()
    assert len(raw_lines) == len(second_lines)


def test_different_seeds_differ_where_rng_used(tmp_path: Path) -> None:
    first_path = tmp_path / "seed-1.ndjson"
    second_path = tmp_path / "seed-2.ndjson"
    run_scenario(1, first_path)
    run_scenario(2, second_path)
    assert strip_wall_clock(first_path) != strip_wall_clock(second_path)


def test_cross_process_determinism_with_different_hash_seeds(tmp_path: Path) -> None:
    script = (
        "import sys\n"
        "from delegbench.sim import SimEngine, derive_rng\n"
        "engine = SimEngine(seed=42, run_id='proc', events_path=sys.argv[1])\n"
        "rng = derive_rng(42, 'workload')\n"
        "value = rng.randint(0, 10**9)\n"
        "frac = rng.random()\n"
        "engine.schedule_at(0.5, lambda: engine.emit('invoke', 'agent', "
        "{'value': value, 'frac': frac, 'order': ['b', 'a']}))\n"
        "engine.run()\n"
        "engine.close()\n"
    )
    outputs: list[bytes] = []
    for hash_seed in ("1", "999"):
        out_path = tmp_path / f"proc-{hash_seed}.ndjson"
        env = dict(os.environ)
        env["PYTHONHASHSEED"] = hash_seed
        existing = env.get("PYTHONPATH")
        paths = [str(REPO_ROOT / "src"), str(REPO_ROOT)]
        if existing:
            paths.append(existing)
        env["PYTHONPATH"] = os.pathsep.join(paths)
        subprocess.run(
            [sys.executable, "-c", script, str(out_path)],
            check=True,
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
        )
        outputs.append(strip_wall_clock(out_path))
    assert outputs[0] == outputs[1]
    assert len(outputs[0]) > 0
