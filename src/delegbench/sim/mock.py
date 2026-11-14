"""Mock MCP tool server and mock A2A hop actors for cross-layer scenarios."""

from __future__ import annotations

from collections.abc import Callable, Mapping

from contracts.enums import EventType

from .actors import Actor, Message
from .engine import SimEngine
from .json_types import JsonValue

ToolHandler = Callable[[dict[str, JsonValue]], JsonValue]


def _as_json_object(value: object) -> dict[str, JsonValue] | None:
    if not isinstance(value, dict):
        return None
    result: dict[str, JsonValue] = {}
    for key, item in value.items():
        if not isinstance(key, str):
            return None
        result[key] = item
    return result


class MockMCPServer(Actor):
    """Deterministic mock MCP tool server.

    Incoming messages of kind ``"mcp_call"`` carry ``{"call_id", "tool", "arguments"}``.
    The server emits an ``invoke`` event, runs the registered pure tool handler and sends a
    ``"mcp_result"`` message back to the caller with ``{"call_id", "tool", "ok", "result",
    "error"}``. Unknown tools and handler failures are reported as ``ok=False``.
    """

    def __init__(
        self,
        actor_id: str,
        engine: SimEngine,
        *,
        tools: Mapping[str, ToolHandler] | None = None,
        clock_skew_s: float = 0.0,
        max_skew_s: float = 5.0,
    ) -> None:
        self._tools: dict[str, ToolHandler] = dict(tools) if tools is not None else {}
        super().__init__(
            actor_id,
            engine,
            clock_skew_s=clock_skew_s,
            max_skew_s=max_skew_s,
        )

    def register_tool(self, name: str, handler: ToolHandler) -> None:
        if not name:
            raise ValueError("tool name must be non-empty")
        self._tools[name] = handler

    def on_message(self, message: Message) -> None:
        if message.kind == "mcp_call":
            self.handle_call(message)
            return
        super().on_message(message)

    def handle_call(self, message: Message) -> Message | None:
        """Execute an MCP tool call message and send the result back to the caller."""

        payload = message.payload
        call_id_raw = payload.get("call_id")
        call_id = call_id_raw if isinstance(call_id_raw, str) else message.msg_id
        tool_raw = payload.get("tool")
        if not isinstance(tool_raw, str) or not tool_raw:
            return self._reply_result(
                message,
                call_id,
                None,
                None,
                ok=False,
                error="missing_tool",
            )
        tool = tool_raw
        arguments_raw = payload.get("arguments")
        if arguments_raw is None:
            arguments: dict[str, JsonValue] = {}
        else:
            parsed = _as_json_object(arguments_raw)
            if parsed is None:
                return self._reply_result(
                    message,
                    call_id,
                    tool,
                    None,
                    ok=False,
                    error="invalid_arguments",
                )
            arguments = parsed
        self.emit(
            EventType.INVOKE,
            {
                "layer": "mcp",
                "call_id": call_id,
                "tool": tool,
                "arguments": arguments,
            },
        )
        handler = self._tools.get(tool)
        if handler is None:
            return self._reply_result(
                message,
                call_id,
                tool,
                None,
                ok=False,
                error="unknown_tool",
            )
        try:
            result = handler(dict(arguments))
        except Exception as exc:
            return self._reply_result(
                message,
                call_id,
                tool,
                None,
                ok=False,
                error=f"tool_error:{type(exc).__name__}",
            )
        return self._reply_result(message, call_id, tool, result, ok=True, error=None)

    def _reply_result(
        self,
        call_message: Message,
        call_id: str,
        tool: str | None,
        result: JsonValue,
        *,
        ok: bool,
        error: str | None,
    ) -> Message:
        payload: dict[str, JsonValue] = {
            "call_id": call_id,
            "ok": ok,
            "result": result,
            "error": error,
        }
        if tool is not None:
            payload["tool"] = tool
        return self.send(call_message.src, "mcp_result", payload)


class MockA2AHop(Actor):
    """Mock A2A hop that forwards delegations across an agent-to-agent boundary.

    Send a message of kind ``"a2a_delegate"`` with payload ``{"target": actor_id,
    "delegation": <opaque JSON>, "hops": <int>, "origin": <str>}``. ``hops`` is the number
    of hops already traversed (default 0); this hop increments it and rejects the message
    with ``a2a_max_hops`` when the incremented value exceeds ``max_hops``. Accepted
    messages emit a ``delegated`` event and are forwarded to ``target`` as a message of
    kind ``"a2a_delegation"`` with ``via`` set to this hop. Missing/invalid targets and
    unknown target actors emit an ``alert`` event instead of forwarding and never emit a
    ``delegated`` event.
    """

    def __init__(
        self,
        actor_id: str,
        engine: SimEngine,
        *,
        max_hops: int = 8,
        clock_skew_s: float = 0.0,
        max_skew_s: float = 5.0,
    ) -> None:
        if max_hops < 1:
            raise ValueError("max_hops must be >= 1")
        self._max_hops = max_hops
        super().__init__(
            actor_id,
            engine,
            clock_skew_s=clock_skew_s,
            max_skew_s=max_skew_s,
        )

    def on_message(self, message: Message) -> None:
        if message.kind == "a2a_delegate":
            self.handle_delegate(message)
            return
        super().on_message(message)

    def handle_delegate(self, message: Message) -> Message | None:
        """Validate, count and forward one A2A delegation message."""

        payload = message.payload
        target_raw = payload.get("target")
        if not isinstance(target_raw, str) or not target_raw:
            self.emit(
                EventType.ALERT,
                {
                    "reason": "invalid_a2a_payload",
                    "msg_id": message.msg_id,
                    "detail": "missing_target",
                },
            )
            return None
        target = target_raw
        raw_hops = payload.get("hops", 0)
        if isinstance(raw_hops, int) and not isinstance(raw_hops, bool) and raw_hops >= 0:
            hops = raw_hops + 1
        else:
            hops = 1
        origin_raw = payload.get("origin")
        origin = origin_raw if isinstance(origin_raw, str) and origin_raw else message.src
        if hops > self._max_hops:
            self.emit(
                EventType.ALERT,
                {
                    "reason": "a2a_max_hops",
                    "target": target,
                    "hops": hops,
                    "origin": origin,
                },
            )
            return None
        try:
            self._engine.get_actor(target)
        except KeyError:
            self.emit(
                EventType.ALERT,
                {
                    "reason": "unknown_a2a_target",
                    "target": target,
                    "origin": origin,
                    "hops": hops,
                },
            )
            return None
        event_payload: dict[str, JsonValue] = {
            "from": message.src,
            "to": target,
            "origin": origin,
            "hops": hops,
        }
        summary_raw = payload.get("summary")
        if isinstance(summary_raw, str):
            event_payload["summary"] = summary_raw
        self.emit(EventType.DELEGATED, event_payload)
        forwarded: dict[str, JsonValue] = dict(payload)
        forwarded["target"] = target
        forwarded["hops"] = hops
        forwarded["origin"] = origin
        forwarded["via"] = self.actor_id
        return self.send(target, "a2a_delegation", forwarded)
