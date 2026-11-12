"""Event bus: contract-validated events written as canonical NDJSON and fanned out.

The bus is deliberately web-free: subscribers are plain callables that receive contract
``Event`` objects. The API layer (N13) adapts those callbacks to SSE. Serialization uses
canonical JSON (sorted keys, compact separators) so identical runs are byte-identical once
wall-clock fields are stripped.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from types import TracebackType
from typing import TextIO

from contracts.enums import EventType
from contracts.models import Event

from .clock import SimClock
from .json_types import JsonValue

Subscriber = Callable[[Event], None]

_FORBIDDEN_SECRET_KEYS = frozenset(
    {
        "secret",
        "secrets",
        "secret_key",
        "private_key",
        "priv_key",
        "sk",
        "password",
        "passphrase",
        "seed_phrase",
        "key_material",
    }
)
_FORBIDDEN_SECRET_SUFFIXES = (
    "_secret",
    "_secret_key",
    "_private_key",
    "_priv_key",
    "_sk",
    "_password",
)


def _is_secret_key(key: str) -> bool:
    lowered = key.lower()
    return lowered in _FORBIDDEN_SECRET_KEYS or lowered.endswith(_FORBIDDEN_SECRET_SUFFIXES)


def _scan_payload_for_secrets(value: object, path: str) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            key_text = key if isinstance(key, str) else str(key)
            if _is_secret_key(key_text):
                raise ValueError(f"event payload contains forbidden secret field {path}.{key_text}")
            _scan_payload_for_secrets(item, f"{path}.{key_text}")
    elif isinstance(value, list | tuple):
        for index, item in enumerate(value):
            _scan_payload_for_secrets(item, f"{path}[{index}]")


def canonical_event_json(event: Event, *, include_wall_clock: bool = True) -> str:
    """Serialize an ``Event`` as canonical JSON.

    Keys are sorted recursively, separators are compact and non-finite floats are rejected.
    Set ``include_wall_clock=False`` to drop ``t_wall_ns`` for determinism comparisons.
    """

    data = event.model_dump(mode="json")
    if not include_wall_clock:
        data.pop("t_wall_ns", None)
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


class Subscription:
    """Handle returned by :meth:`EventBus.subscribe`; call :meth:`unsubscribe` to stop."""

    __slots__ = ("_active", "_bus", "_subscriber")

    def __init__(self, bus: EventBus, subscriber: Subscriber) -> None:
        self._bus = bus
        self._subscriber = subscriber
        self._active = True

    @property
    def active(self) -> bool:
        return self._active

    def unsubscribe(self) -> None:
        if self._active:
            self._active = False
            self._bus._remove_subscriber(self._subscriber)


class EventBus:
    """Emits contract ``Event`` records to NDJSON sink, in-memory capture and subscribers."""

    def __init__(
        self,
        run_id: str,
        *,
        clock: SimClock,
        path: str | Path | None = None,
        stream: TextIO | None = None,
        capture: bool = False,
        auto_flush: bool = True,
    ) -> None:
        if not run_id:
            raise ValueError("run_id must be non-empty")
        if path is not None and stream is not None:
            raise ValueError("pass either path or stream, not both")
        self._run_id = run_id
        self._clock = clock
        self._seq = 0
        self._subscribers: list[Subscriber] = []
        self._capture = capture
        self._events: list[Event] = []
        self._auto_flush = auto_flush
        self._closed = False
        self._owns_stream = False
        if path is not None:
            self._stream: TextIO | None = Path(path).open(  # noqa: SIM115 - closed by EventBus.close
                "w", encoding="utf-8", newline="\n"
            )
            self._owns_stream = True
        else:
            self._stream = stream

    @property
    def run_id(self) -> str:
        return self._run_id

    @property
    def clock(self) -> SimClock:
        return self._clock

    @property
    def next_seq(self) -> int:
        return self._seq

    @property
    def events(self) -> list[Event]:
        """Copy of captured events (empty unless ``capture=True``)."""

        return list(self._events)

    @property
    def closed(self) -> bool:
        return self._closed

    def subscribe(self, subscriber: Subscriber) -> Subscription:
        """Register a callback invoked synchronously for every emitted event, in order."""

        if self._closed:
            raise RuntimeError("event bus is closed")
        self._subscribers.append(subscriber)
        return Subscription(self, subscriber)

    def _remove_subscriber(self, subscriber: Subscriber) -> None:
        for index, current in enumerate(self._subscribers):
            if current is subscriber:
                del self._subscribers[index]
                return

    def emit(
        self,
        event_type: EventType | str,
        actor: str,
        payload: Mapping[str, JsonValue] | None = None,
        *,
        t_sim: float | None = None,
        wall_ns: int | None = None,
    ) -> Event:
        """Validate, serialize, persist and fan out one event.

        ``t_sim`` defaults to the bus clock; ``wall_ns`` defaults to ``perf_counter_ns()``.
        Secret-shaped payload keys are rejected before anything is written.
        """

        if self._closed:
            raise RuntimeError("event bus is closed")
        if not actor:
            raise ValueError("event actor must be non-empty")
        normalized_type = event_type if isinstance(event_type, EventType) else EventType(event_type)
        payload_dict: dict[str, JsonValue] = dict(payload) if payload is not None else {}
        _scan_payload_for_secrets(payload_dict, "payload")
        seq = self._seq
        event = Event(
            run_id=self._run_id,
            seq=seq,
            t_sim=self._clock.now() if t_sim is None else t_sim,
            t_wall_ns=time.perf_counter_ns() if wall_ns is None else wall_ns,
            type=normalized_type,
            actor=actor,
            payload=payload_dict,
        )
        line = canonical_event_json(event)
        self._seq = seq + 1
        if self._stream is not None:
            self._stream.write(line + "\n")
            if self._auto_flush:
                self._stream.flush()
        if self._capture:
            self._events.append(event)
        for subscriber in tuple(self._subscribers):
            subscriber(event)
        return event

    def flush(self) -> None:
        if self._stream is not None:
            self._stream.flush()

    def close(self) -> None:
        if self._closed:
            return
        if self._stream is not None:
            self._stream.flush()
            if self._owns_stream:
                self._stream.close()
        self._closed = True

    def __enter__(self) -> EventBus:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()
