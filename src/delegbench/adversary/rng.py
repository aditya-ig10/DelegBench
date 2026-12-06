"""Deterministic RNG stream helpers for the adaptive adversary.

No module-level or global random state is used. Streams are seeded from
SHA-256 over the base run seed and labels so two streams never share a
sequence and stream identity does not depend on call order.
"""

from __future__ import annotations

import hashlib
import random

__all__ = ["derive_rng", "derive_seed"]


def derive_seed(seed: int, *labels: str) -> int:
    """Derive a deterministic 64-bit integer seed from ``seed`` and labels."""

    material = "|".join([str(seed), *labels]).encode("utf-8")
    digest = hashlib.sha256(material).digest()
    return int.from_bytes(digest[:8], "big")


def derive_rng(seed: int, *labels: str) -> random.Random:
    """Create an independent deterministic ``random.Random`` stream."""

    return random.Random(derive_seed(seed, *labels))
