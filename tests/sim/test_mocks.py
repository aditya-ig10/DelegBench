"""Mock MCP server and mock A2A hop tests, including a cross-layer scenario."""

from __future__ import annotations

from contracts.models import JsonValue

from delegbench.sim import (
    AgentActor,
    LinkProfile,
    Message,
    MockA2AHop,
    MockMCPServer,
    NetworkConfig,
    SimEngine,
    SimNetwork,
)


def _tool(arguments: dict[str, JsonValue]) -> JsonValue:
    return {"echo": arguments.get("text"), "double": int(arguments.get("n", 0)) * 2}


def test_mcp_tool_call_returns_result_and_emits_invoke() -> None:
    engine = SimEngine(seed=1, network=SimNetwork(), capture_events=True)
    agent = AgentActor("agent", engine)
    server = MockMCPServer("mcp", engine, tools={"echo": _tool})
    results: list[Message] = []
    agent.on("mcp_result", results.append)
    agent.send(
        server,
        "mcp_call",
        {"call_id": "c1", "tool": "echo", "arguments": {"text": "hi", "n": 4}},
    )
    engine.run()
    assert len(results) == 1
    assert results[0].payload == {
        "call_id": "c1",
        "ok": True,
        "result": {"echo": "hi", "double": 8},
        "error": None,
        "tool": "echo",
    }
    events = engine.bus.events
    assert len(events) == 1
    assert events[0].type == "invoke"
    assert events[0].actor == "mcp"
    assert events[0].payload["layer"] == "mcp"
    assert events[0].payload["tool"] == "echo"
    assert events[0].payload["arguments"] == {"text": "hi", "n": 4}


def test_mcp_error_paths_missing_unknown_invalid_and_exception() -> None:
    engine = SimEngine(seed=2, network=SimNetwork())
    agent = AgentActor("agent", engine)
    server = MockMCPServer("mcp", engine)
    server.register_tool("boom", lambda arguments: _raise_value_error())
    results: list[Message] = []
    agent.on("mcp_result", results.append)
    agent.send(server, "mcp_call", {"call_id": "c-missing", "arguments": {}})
    agent.send(server, "mcp_call", {"call_id": "c-unknown", "tool": "nope"})
    agent.send(server, "mcp_call", {"call_id": "c-args", "tool": "boom", "arguments": []})
    agent.send(server, "mcp_call", {"call_id": "c-boom", "tool": "boom", "arguments": {}})
    engine.run()
    assert [message.payload["error"] for message in results] == [
        "missing_tool",
        "unknown_tool",
        "invalid_arguments",
        "tool_error:ValueError",
    ]
    assert all(message.payload["ok"] is False for message in results)
    assert [message.payload["call_id"] for message in results] == [
        "c-missing",
        "c-unknown",
        "c-args",
        "c-boom",
    ]


def _raise_value_error() -> JsonValue:
    raise ValueError("tool failed deterministically")


def test_mcp_call_missing_call_id_falls_back_to_message_id() -> None:
    engine = SimEngine(seed=3, network=SimNetwork())
    agent = AgentActor("agent", engine)
    server = MockMCPServer("mcp", engine, tools={"echo": _tool})
    results: list[Message] = []
    agent.on("mcp_result", results.append)
    sent = agent.send(server, "mcp_call", {"tool": "echo", "arguments": {"n": 2}})
    engine.run()
    assert results[0].payload["call_id"] == sent.msg_id
    assert results[0].payload["ok"] is True


def test_cross_layer_mcp_tool_output_taints_a2a_delegation() -> None:
    network = SimNetwork(NetworkConfig(default_profile=LinkProfile(latency_s=0.1)))
    engine = SimEngine(seed=4, network=network, capture_events=True)
    caller = AgentActor("caller", engine)
    server = MockMCPServer("mcp", engine, tools={"lookup": _tool})
    hop = MockA2AHop("a2a-hop", engine, max_hops=4)
    recipient = AgentActor("recipient", engine)
    received: list[Message] = []
    recipient.on("a2a_delegation", received.append)

    def on_mcp_result(message: Message) -> None:
        caller.send(
            hop,
            "a2a_delegate",
            {
                "target": "recipient",
                "delegation": {
                    "origin_tool": message.payload.get("tool"),
                    "tool_result": message.payload.get("result"),
                },
                "summary": "mcp-to-a2a",
            },
        )

    caller.on("mcp_result", on_mcp_result)
    caller.send(
        server,
        "mcp_call",
        {"call_id": "c1", "tool": "lookup", "arguments": {"text": "x", "n": 3}},
    )
    engine.run()
    assert len(received) == 1
    payload = received[0].payload
    assert payload["hops"] == 1
    assert payload["origin"] == "caller"
    assert payload["via"] == "a2a-hop"
    assert payload["target"] == "recipient"
    assert payload["delegation"] == {
        "origin_tool": "lookup",
        "tool_result": {"echo": "x", "double": 6},
    }
    assert received[0].arrival_at is not None
    assert received[0].arrival_at > 0.0
    events = engine.bus.events
    assert [event.type for event in events] == ["invoke", "delegated"]
    assert events[0].payload["layer"] == "mcp"
    assert events[1].actor == "a2a-hop"
    assert events[1].payload == {
        "from": "caller",
        "to": "recipient",
        "origin": "caller",
        "hops": 1,
        "summary": "mcp-to-a2a",
    }


def test_a2a_hop_enforces_max_hops_and_validates_payloads() -> None:
    engine = SimEngine(seed=5, network=SimNetwork(), capture_events=True)
    caller = AgentActor("caller", engine)
    hop = MockA2AHop("hop", engine, max_hops=2)
    relay = MockA2AHop("relay", engine, max_hops=2)
    recipient = AgentActor("recipient", engine)
    received: list[Message] = []
    relayed: list[Message] = []
    recipient.on("a2a_delegation", received.append)
    relay.on("a2a_delegation", relayed.append)

    caller.send(hop, "a2a_delegate", {"target": "recipient", "hops": 1})
    caller.send(hop, "a2a_delegate", {"target": "recipient", "hops": 2})
    caller.send(hop, "a2a_delegate", {"target": "ghost"})
    caller.send(hop, "a2a_delegate", {})
    caller.send(hop, "a2a_delegate", {"target": "relay", "delegation": {"a": 1}})
    engine.run()
    assert len(received) == 1
    assert len(relayed) == 1
    events = engine.bus.events
    types = [event.type for event in events]
    assert types.count("delegated") == 2
    alerts = [event for event in events if event.type == "alert"]
    assert [alert.payload["reason"] for alert in alerts] == [
        "a2a_max_hops",
        "unknown_a2a_target",
        "invalid_a2a_payload",
    ]
    assert alerts[0].payload["hops"] == 3
    assert received[0].payload["target"] == "recipient"
    assert received[0].payload["hops"] == 2
    assert "delegation" not in received[0].payload
    assert relayed[0].payload["target"] == "relay"
    assert relayed[0].payload["hops"] == 1
    assert relayed[0].payload["delegation"] == {"a": 1}


def test_mock_actor_validation() -> None:
    engine = SimEngine(seed=6, network=SimNetwork())
    try:
        MockA2AHop("hop", engine, max_hops=0)
    except ValueError as exc:
        assert "max_hops" in str(exc)
    else:
        raise AssertionError("expected ValueError")
