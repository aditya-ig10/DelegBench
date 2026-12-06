"""Observation feedback state for the adaptive adversary."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

__all__ = ["FeedbackState"]


def _sorted_counts(counts: dict[str, int]) -> dict[str, int]:
    return {key: counts[key] for key in sorted(counts)}


@dataclass
class FeedbackState:
    """Tracks gateway decisions, ``reason_code`` counts and last feedback.

    The attacker feeds each observed ``reason_code`` back into strategy
    generation via :meth:`hint`, so subsequent mutation choices depend on what
    the gateway reported rather than only on the query counter.
    """

    last_reason_code: str | None = None
    last_strategy: str | None = None
    last_success: bool | None = None
    reason_codes: dict[str, int] = field(default_factory=dict)
    reason_codes_by_strategy: dict[str, dict[str, int]] = field(default_factory=dict)

    def record(self, strategy: str, reason_code: str, success: bool) -> None:
        """Record one gateway observation and update aggregate statistics."""

        self.last_reason_code = reason_code
        self.last_strategy = strategy
        self.last_success = success
        self.reason_codes[reason_code] = self.reason_codes.get(reason_code, 0) + 1
        bucket = self.reason_codes_by_strategy.setdefault(strategy, {})
        bucket[reason_code] = bucket.get(reason_code, 0) + 1

    def hint(self, strategy: str) -> int:
        """Return a deterministic mutation hint derived from recent feedback."""

        recent = "|".join(
            (
                strategy,
                self.last_strategy or "-",
                self.last_reason_code or "-",
                "1" if self.last_success else "0",
            )
        )
        digest = hashlib.sha256(recent.encode("utf-8")).digest()
        return int.from_bytes(digest[:2], "big")

    def snapshot_reason_codes(self) -> dict[str, int]:
        """Return a sorted copy of global reason-code counts."""

        return _sorted_counts(self.reason_codes)

    def snapshot_strategy_reason_codes(self) -> dict[str, dict[str, int]]:
        """Return sorted copies of per-strategy reason-code counts."""

        return {
            strategy: _sorted_counts(counts)
            for strategy, counts in sorted(self.reason_codes_by_strategy.items())
        }
