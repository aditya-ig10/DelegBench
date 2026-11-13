"""Deterministic discrete-event simulation engine for DelegBench (N06).

Public entry points:

- :class:`SimEngine` — priority-queue engine, simulated clock, RNG streams, network, bus.
- :class:`EventBus` — contract-validated canonical NDJSON events and callback fan-out.
- :class:`ClockView` — bounded per-actor clock skew view over :class:`SimClock`.
- :class:`NetworkModel` / :class:`SimNetwork` — pluggable latency/jitter/outage model.
- :class:`Actor`, :class:`AgentActor`, :class:`GatewayActor` — actor abstractions.
- :class:`MockMCPServer`, :class:`MockA2AHop` — cross-layer mock services.

This package uses only the Python standard library and ``contracts``; it has no web or UI
imports. Wall-clock fields (``Event.t_wall_ns`` and captured latency) are the only
non-deterministic outputs.
"""

from .actors import Actor, AgentActor, Decider, GatewayActor, Message, MessageHandler
from .clock import ClockView, SimClock, TimeSource, wall_clock_ns, wall_latency_ns
from .engine import ScheduledHandle, SimEngine
from .events import EventBus, Subscriber, Subscription, canonical_event_json
from .mock import MockA2AHop, MockMCPServer, ToolHandler
from .network import (
    LinkProfile,
    NetworkConfig,
    NetworkModel,
    NullNetwork,
    OfflineWindow,
    OutagePolicy,
    PartitionWindow,
    SimNetwork,
    Transmission,
)
from .rng import RngRegistry, derive_rng, derive_seed

__all__ = [
    "Actor",
    "AgentActor",
    "ClockView",
    "Decider",
    "EventBus",
    "GatewayActor",
    "LinkProfile",
    "Message",
    "MessageHandler",
    "MockA2AHop",
    "MockMCPServer",
    "NetworkConfig",
    "NetworkModel",
    "NullNetwork",
    "OfflineWindow",
    "OutagePolicy",
    "PartitionWindow",
    "RngRegistry",
    "ScheduledHandle",
    "SimClock",
    "SimEngine",
    "SimNetwork",
    "Subscriber",
    "Subscription",
    "TimeSource",
    "ToolHandler",
    "Transmission",
    "canonical_event_json",
    "derive_rng",
    "derive_seed",
    "wall_clock_ns",
    "wall_latency_ns",
]
