"""Actor tests: messaging, gateways, handlers, dropped messages and clock views."""

from __future__ import annotations

import pytest
from contracts.enums import Action
from contracts.models import Decision, Event

from delegbench.sim import (
    AgentActor,
    GatewayActor,
    LinkProfile,
    Message,
    NetworkConfig,
    OfflineWindow,
    OutagePolicy,
    PartitionWindow,
    SimEngine,
    SimNetwork,
)


def _allow_decider(message: Message) -> Decision:
    resource = message.payload.get("resource")
    allowed = resource in {"/allowed", "/files/team/report"}
    return Decision(
        allow=allowed,
        reason_code="allowed" if allowed else "out_of_scope",
        trace=["authz", "scope_check"],
    )


def test_agent_gateway_roundtrip_with_latency_and_events() -> None:
    network = SimNetwork(NetworkConfig(default_profile=LinkProfile(latency_s=0.5)))
    engine = SimEngine(seed=1, network=network, capture_events=True)
    agent = AgentActor("agent", engine)
    gateway = GatewayActor("gateway", engine, decider=_allow_decider, reply=True)
    replies: list[dict[str, object]] = []
    agent.on("decision", lambda message: replies.append(dict(message.payload)))

    message = agent.invoke(
        gateway,
        "req-1",
        "/allowed",
        Action.READ,
        args={"n": 1},
        audience="gateway",
        size_bytes=128,
    )
    assert message.src == "agent"
    assert message.dst == "gateway"
    assert message.arrival_at == pytest.approx(0.5)
    assert message.dropped is False
    assert agent.received_count == 0

    engine.run()
    assert gateway.received_count == 1
    assert replies == [{"request_id": "req-1", "allow": True, "reason_code": "allowed"}]
    assert gateway.last_latency_ns is not None
    assert gateway.last_latency_ns >= 0

    events = engine.bus.events
    assert [event.type for event in events] == ["invoke", "decision"]
    assert events[0].actor == "gateway"
    assert events[0].t_sim == pytest.approx(0.5)
    assert events[0].payload["request_id"] == "req-1"
    assert events[0].payload["action"] == "read"
    assert events[1].payload == {
        "request_id": "req-1",
        "message_id": message.msg_id,
        "allow": True,
        "reason_code": "allowed",
        "trace": ["authz", "scope_check"],
    }
    assert events[1].t_sim == pytest.approx(0.5)


def test_gateway_denies_out_of_scope_and_agent_receives_reply() -> None:
    engine = SimEngine(seed=2, network=SimNetwork(), capture_events=True)
    agent = AgentActor("agent", engine)
    gateway = GatewayActor("gateway", engine, decider=_allow_decider, reply=True)
    replies: list[dict[str, object]] = []
    agent.on("decision", lambda message: replies.append(dict(message.payload)))
    agent.invoke(gateway, "req-denied", "/denied", "read")
    engine.run()
    assert gateway.last_latency_ns is not None
    assert replies == [{"request_id": "req-denied", "allow": False, "reason_code": "out_of_scope"}]
    events = engine.bus.events
    assert [event.type for event in events] == ["invoke", "decision"]
    assert events[1].payload["allow"] is False
    assert events[1].payload["reason_code"] == "out_of_scope"


def test_gateway_without_decider_uses_registered_handler() -> None:
    engine = SimEngine(seed=3, network=SimNetwork())
    agent = AgentActor("agent", engine)
    gateway = GatewayActor("gateway", engine)
    seen: list[Message] = []
    gateway.on("invoke", seen.append)
    agent.invoke(gateway, "req-1", "/allowed", "read")
    engine.run()
    assert len(seen) == 1
    assert seen[0].payload["request_id"] == "req-1"
    assert gateway.received_count == 1
    with pytest.raises(RuntimeError):
        gateway.handle_invoke(seen[0])


def test_handlers_run_in_registration_order_and_send_after() -> None:
    engine = SimEngine(seed=4, network=SimNetwork())
    sender = AgentActor("sender", engine)
    receiver = AgentActor("receiver", engine)
    order: list[str] = []
    receiver.on("ping", lambda message: order.append(f"first:{message.payload['n']}"))
    receiver.on("ping", lambda message: order.append(f"second:{message.payload['n']}"))
    sender.send_after(0.75, receiver, "ping", {"n": 1})
    sender.send_at(1.5, receiver, "ping", {"n": 2})
    engine.run()
    assert order == ["first:1", "second:1", "first:2", "second:2"]
    assert receiver.received_count == 2


def test_partition_drops_message_and_emits_alert() -> None:
    network = SimNetwork(NetworkConfig(partitions=(PartitionWindow("agent", "gateway", 0.0, 5.0),)))
    engine = SimEngine(seed=5, network=network, capture_events=True)
    agent = AgentActor("agent", engine)
    gateway = GatewayActor("gateway", engine, decider=_allow_decider)
    dropped = agent.invoke(gateway, "req-1", "/allowed", "read")
    assert dropped.dropped is True
    assert dropped.outage == "partition"
    assert dropped.arrival_at is None
    engine.run()
    assert gateway.received_count == 0
    events = engine.bus.events
    assert len(events) == 1
    assert events[0].type == "alert"
    assert events[0].payload["kind"] == "message_dropped"
    assert events[0].payload["outage"] == "partition"
    assert events[0].payload["message_kind"] == "invoke"


def test_offline_window_defer_delays_delivery_until_window_end() -> None:
    network = SimNetwork(
        NetworkConfig(
            default_profile=LinkProfile(latency_s=0.25),
            offline_windows=(OfflineWindow("gateway", 1.0, 4.0),),
            outage_policy=OutagePolicy.DEFER,
        )
    )
    engine = SimEngine(seed=6, network=network, capture_events=True)
    agent = AgentActor("agent", engine)
    gateway = GatewayActor("gateway", engine, decider=_allow_decider)

    def send_early() -> None:
        agent.invoke(gateway, "req-early", "/allowed", "read")

    agent.schedule_at(1.5, send_early)
    engine.run()
    assert gateway.received_count == 1
    events = engine.bus.events
    assert events[0].type == "invoke"
    assert events[0].t_sim == pytest.approx(4.25)


def test_network_partition_after_window_delivers() -> None:
    network = SimNetwork(
        NetworkConfig(
            default_profile=LinkProfile(latency_s=0.1),
            partitions=(PartitionWindow("agent", "gateway", 1.0, 2.0),),
        )
    )
    engine = SimEngine(seed=7, network=network)
    agent = AgentActor("agent", engine)
    gateway = GatewayActor("gateway", engine, decider=_allow_decider)
    agent.schedule_at(2.0, lambda: agent.invoke(gateway, "req-late", "/allowed", "read"))
    engine.run()
    assert gateway.received_count == 1


def test_send_to_unknown_actor_and_duplicate_actor_ids() -> None:
    engine = SimEngine(seed=8, network=SimNetwork())
    agent = AgentActor("agent", engine)
    with pytest.raises(KeyError):
        agent.send("ghost", "ping", {})
    with pytest.raises(ValueError):
        AgentActor("agent", engine)
    with pytest.raises(ValueError):
        agent.send("agent", "", {})
    with pytest.raises(ValueError):
        agent.send("agent", "ping", {}, size_bytes=-1)
    with pytest.raises(ValueError):
        AgentActor("", engine)


def test_gateway_clock_skew_and_decider_view() -> None:
    engine = SimEngine(seed=9, network=SimNetwork())
    agent = AgentActor("agent", engine, clock_skew_s=2.0)
    observed: list[float] = []
    gateway_holder: list[GatewayActor] = []

    def decider(message: Message) -> Decision:
        observed.append(gateway_holder[0].now())
        return _allow_decider(message)

    gateway = GatewayActor(
        "gateway",
        engine,
        decider=decider,
        clock_skew_s=-1.5,
    )
    gateway_holder.append(gateway)
    assert agent.clock != gateway.clock
    agent.schedule_at(10.0, lambda: agent.invoke(gateway, "req", "/allowed", "read"))
    engine.run()
    assert observed == [pytest.approx(8.5)]


def test_event_helper_uses_true_time_and_actor_id() -> None:
    engine = SimEngine(seed=10, capture_events=True)
    skewed = AgentActor("skewed", engine, clock_skew_s=3.0)
    engine.schedule_at(
        5.0,
        lambda: skewed.emit("alert", {"skewed_now": skewed.now()}),
    )
    engine.run()
    events = engine.bus.events
    assert len(events) == 1
    assert events[0].actor == "skewed"
    assert events[0].t_sim == 5.0
    assert events[0].payload["skewed_now"] == 8.0


def test_event_model_type_is_usable_for_validation() -> None:
    engine = SimEngine(seed=11, capture_events=True)
    event: Event = engine.emit("run_started", "harness", {"ok": True})
    assert event.type == "run_started"
