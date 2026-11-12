"""Actor abstractions: clock-skewed endpoints that schedule work and message each other.

Actors are thin, deterministic wrappers around the engine. Protocol decisions read
``actor.now()`` (the bounded skewed clock view), while the event stream and engine
scheduling always use the true engine clock so the true timeline stays reproducible.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

from contracts.enums import Action, EventType
from contracts.models import Decision, Event

from .clock import ClockView, wall_clock_ns, wall_latency_ns
from .engine import ScheduledHandle, SimEngine
from .json_types import JsonValue


@dataclass(slots=True)
class Message:
    """A simulated message between actors, delivered via the network model."""

    msg_id: str
    src: str
    dst: str
    kind: str
    payload: dict[str, JsonValue] = field(default_factory=dict)
    size_bytes: int = 0
    sent_at: float = 0.0
    arrival_at: float | None = None
    dropped: bool = False
    outage: str | None = None


MessageHandler = Callable[[Message], None]


class Actor:
    """Base simulated actor with clock skew, scheduling helpers and messaging."""

    def __init__(
        self,
        actor_id: str,
        engine: SimEngine,
        *,
        clock_skew_s: float = 0.0,
        max_skew_s: float = 5.0,
    ) -> None:
        if not actor_id:
            raise ValueError("actor_id must be non-empty")
        self._actor_id = actor_id
        self._engine = engine
        self._clock_view = ClockView(
            base=engine.clock,
            skew_seconds=clock_skew_s,
            max_skew_seconds=max_skew_s,
        )
        self._msg_seq = 0
        self._handlers: dict[str, list[MessageHandler]] = {}
        self._received = 0
        engine.register_actor(self)

    @property
    def actor_id(self) -> str:
        return self._actor_id

    @property
    def engine(self) -> SimEngine:
        return self._engine

    @property
    def clock(self) -> ClockView:
        """Bounded skewed clock view for protocol temporal checks."""

        return self._clock_view

    @property
    def clock_skew(self) -> float:
        return self._clock_view.skew_seconds

    @property
    def received_count(self) -> int:
        return self._received

    def set_clock_skew(self, skew_seconds: float) -> None:
        """Replace this actor's clock skew, enforcing the configured bound."""

        self._clock_view = self._clock_view.with_skew(skew_seconds)

    def now(self) -> float:
        """Current simulated time as seen by this actor (with skew)."""

        return self._clock_view.now()

    def base_now(self) -> float:
        """Current simulated time on the engine clock (unskewed)."""

        return self._engine.now()

    def emit(
        self,
        event_type: EventType | str,
        payload: Mapping[str, JsonValue] | None = None,
        *,
        actor: str | None = None,
    ) -> Event:
        """Emit an event with true simulated time and this actor as default source."""

        return self._engine.bus.emit(
            event_type,
            self._actor_id if actor is None else actor,
            payload,
            t_sim=self._engine.now(),
        )

    def schedule_at(
        self,
        t_sim: float,
        callback: Callable[[], None],
        *,
        name: str | None = None,
    ) -> ScheduledHandle:
        """Schedule work on the engine clock at absolute simulated time ``t_sim``."""

        return self._engine.schedule_at(t_sim, callback, name=name)

    def schedule_in(
        self,
        delay_s: float,
        callback: Callable[[], None],
        *,
        name: str | None = None,
    ) -> ScheduledHandle:
        """Schedule work after a simulated delay."""

        return self._engine.schedule_in(delay_s, callback, name=name)

    def on(self, kind: str, handler: MessageHandler) -> None:
        """Register a handler for received messages of ``kind`` (in registration order)."""

        if not kind:
            raise ValueError("message kind must be non-empty")
        self._handlers.setdefault(kind, []).append(handler)

    def receive(self, message: Message) -> None:
        """Entry point for delivered messages; increments the receive counter."""

        self._received += 1
        self.on_message(message)

    def on_message(self, message: Message) -> None:
        """Dispatch a delivered message to handlers registered for its kind."""

        for handler in tuple(self._handlers.get(message.kind, ())):
            handler(message)

    def send(
        self,
        dst: Actor | str,
        kind: str,
        payload: Mapping[str, JsonValue] | None = None,
        *,
        size_bytes: int = 0,
    ) -> Message:
        """Send a message through the network model, scheduling delivery on arrival.

        Dropped transmissions emit an ``alert`` event describing the outage. Delivered
        messages are dispatched to ``dst`` at ``arrival_time`` on the engine clock.
        """

        if not kind:
            raise ValueError("message kind must be non-empty")
        if size_bytes < 0:
            raise ValueError("size_bytes must be >= 0")
        dst_id = dst.actor_id if isinstance(dst, Actor) else dst
        target = self._engine.get_actor(dst_id)
        msg_id = f"{self._actor_id}:m{self._msg_seq}"
        self._msg_seq += 1
        now = self._engine.now()
        message = Message(
            msg_id=msg_id,
            src=self._actor_id,
            dst=dst_id,
            kind=kind,
            payload=dict(payload) if payload is not None else {},
            size_bytes=size_bytes,
            sent_at=now,
        )
        transmission = self._engine.network.transmit(
            self._actor_id,
            dst_id,
            now=now,
            size_bytes=size_bytes,
        )
        if transmission.dropped:
            message.dropped = True
            message.outage = transmission.outage
            self.emit(
                EventType.ALERT,
                {
                    "kind": "message_dropped",
                    "msg_id": msg_id,
                    "dst": dst_id,
                    "message_kind": kind,
                    "outage": transmission.outage or "unknown",
                },
            )
            return message
        arrival = transmission.arrival_time
        if arrival is None:
            raise ValueError("network model marked transmission delivered without arrival_time")
        message.arrival_at = arrival
        self._engine.schedule_at(
            arrival,
            lambda: target.receive(message),
            name=f"deliver:{msg_id}",
        )
        return message

    def send_after(
        self,
        delay_s: float,
        dst: Actor | str,
        kind: str,
        payload: Mapping[str, JsonValue] | None = None,
        *,
        size_bytes: int = 0,
    ) -> ScheduledHandle:
        """Schedule a :meth:`send` after ``delay_s`` simulated seconds."""

        dst_id = dst.actor_id if isinstance(dst, Actor) else dst
        payload_copy = dict(payload) if payload is not None else None

        def _send() -> None:
            self.send(dst_id, kind, payload_copy, size_bytes=size_bytes)

        return self._engine.schedule_in(delay_s, _send, name=f"send:{self._actor_id}->{dst_id}")

    def send_at(
        self,
        t_sim: float,
        dst: Actor | str,
        kind: str,
        payload: Mapping[str, JsonValue] | None = None,
        *,
        size_bytes: int = 0,
    ) -> ScheduledHandle:
        """Schedule a :meth:`send` at absolute simulated time ``t_sim``."""

        dst_id = dst.actor_id if isinstance(dst, Actor) else dst
        payload_copy = dict(payload) if payload is not None else None

        def _send() -> None:
            self.send(dst_id, kind, payload_copy, size_bytes=size_bytes)

        return self._engine.schedule_at(
            t_sim,
            _send,
            name=f"send:{self._actor_id}->{dst_id}",
        )


class AgentActor(Actor):
    """Simulated agent that can emit invocations toward a gateway."""

    def __init__(
        self,
        actor_id: str,
        engine: SimEngine,
        *,
        role: str = "agent",
        clock_skew_s: float = 0.0,
        max_skew_s: float = 5.0,
    ) -> None:
        self.role = role
        super().__init__(
            actor_id,
            engine,
            clock_skew_s=clock_skew_s,
            max_skew_s=max_skew_s,
        )

    def invoke(
        self,
        gateway: GatewayActor | str,
        request_id: str,
        resource: str,
        action: Action | str,
        *,
        args: Mapping[str, JsonValue] | None = None,
        audience: str | None = None,
        size_bytes: int = 0,
    ) -> Message:
        """Send an invocation message to a gateway actor."""

        payload: dict[str, JsonValue] = {
            "request_id": request_id,
            "resource": resource,
            "action": action.value if isinstance(action, Action) else action,
            "args": dict(args) if args is not None else {},
            "audience": audience,
        }
        return self.send(gateway, "invoke", payload, size_bytes=size_bytes)


Decider = Callable[[Message], Decision]


class GatewayActor(Actor):
    """Simulated gateway that evaluates invocation messages with a pluggable decider.

    The decider receives the invocation :class:`Message` and returns a contract
    :class:`Decision`. The gateway emits ``invoke`` and ``decision`` events and records
    wall-clock evaluation latency captured with ``perf_counter_ns``.
    """

    def __init__(
        self,
        actor_id: str,
        engine: SimEngine,
        *,
        decider: Decider | None = None,
        reply: bool = False,
        clock_skew_s: float = 0.0,
        max_skew_s: float = 5.0,
    ) -> None:
        self._decider = decider
        self._reply = reply
        self._last_latency_ns: int | None = None
        super().__init__(
            actor_id,
            engine,
            clock_skew_s=clock_skew_s,
            max_skew_s=max_skew_s,
        )

    def set_decider(self, decider: Decider | None) -> None:
        self._decider = decider

    @property
    def last_latency_ns(self) -> int | None:
        """Wall-clock evaluation latency of the most recent invocation (perf_counter_ns)."""

        return self._last_latency_ns

    def on_message(self, message: Message) -> None:
        if message.kind == "invoke" and self._decider is not None:
            self.handle_invoke(message)
            return
        super().on_message(message)

    def handle_invoke(self, message: Message) -> Decision:
        """Run the decider, emit invoke/decision events and optionally reply."""

        decider = self._decider
        if decider is None:
            raise RuntimeError("gateway has no decider configured")
        request_id_raw = message.payload.get("request_id")
        request_id = request_id_raw if isinstance(request_id_raw, str) else message.msg_id
        invoke_payload: dict[str, JsonValue] = {
            "request_id": request_id,
            "message_id": message.msg_id,
            "resource": message.payload.get("resource"),
            "action": message.payload.get("action"),
        }
        self.emit(EventType.INVOKE, invoke_payload)
        start_ns = wall_clock_ns()
        decision = decider(message)
        self._last_latency_ns = wall_latency_ns(start_ns)
        decision_payload: dict[str, JsonValue] = {
            "request_id": request_id,
            "message_id": message.msg_id,
            "allow": decision.allow,
            "reason_code": decision.reason_code,
            "trace": list(decision.trace),
        }
        self.emit(EventType.DECISION, decision_payload)
        if self._reply:
            reply_payload: dict[str, JsonValue] = {
                "request_id": request_id,
                "allow": decision.allow,
                "reason_code": decision.reason_code,
            }
            self.send(message.src, "decision", reply_payload)
        return decision
