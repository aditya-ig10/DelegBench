"""JSON value type used for sim payloads.

Structurally identical to the JSON value type in ``contracts``; kept local so ``sim``
depends only on stdlib and ``contracts`` public models (not directly on pydantic).
"""

from __future__ import annotations

type JsonValue = str | int | float | bool | list[JsonValue] | dict[str, JsonValue] | None
