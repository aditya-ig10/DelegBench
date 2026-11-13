"""Deterministic, independent RNG streams derived from a run seed and component name.

No module-level or global ``random`` state is used. Every stream is a private
``random.Random`` instance seeded from HMAC-SHA256 over the base seed and labels, so two
components never share a sequence and stream identity does not depend on call order.
"""

from __future__ import annotations

import hashlib
import hmac
import random

_DOMAIN = b"delegbench/sim/rng/v1"


def _encode_labels(labels: tuple[str, ...]) -> bytes:
    parts = [_DOMAIN]
    for label in labels:
        raw = label.encode("utf-8")
        parts.append(len(raw).to_bytes(4, "big"))
        parts.append(raw)
    return b"".join(parts)


def derive_seed(seed: int, *labels: str) -> int:
    """Derive a 256-bit integer seed for the given labels from ``seed``."""

    key = str(seed).encode("utf-8")
    digest = hmac.new(key, _encode_labels(labels), hashlib.sha256).digest()
    return int.from_bytes(digest, "big")


def derive_rng(seed: int, component: str, name: str = "") -> random.Random:
    """Create an independent RNG stream for ``(component, name)`` under ``seed``."""

    if not component:
        raise ValueError("component must be a non-empty name")
    return random.Random(derive_seed(seed, "rng", component, name))


class RngRegistry:
    """Per-run cache of named RNG streams with order-independent stream identity."""

    __slots__ = ("_seed", "_streams")

    def __init__(self, seed: int) -> None:
        self._seed = int(seed)
        self._streams: dict[tuple[str, str], random.Random] = {}

    @property
    def seed(self) -> int:
        return self._seed

    def stream(self, component: str, name: str = "") -> random.Random:
        """Return the cached RNG for ``(component, name)``, creating it on first use."""

        if not component:
            raise ValueError("component must be a non-empty name")
        key = (component, name)
        rng = self._streams.get(key)
        if rng is None:
            rng = derive_rng(self._seed, component, name)
            self._streams[key] = rng
        return rng
