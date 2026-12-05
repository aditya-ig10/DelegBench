"""Deterministic UCB1 bandit over adaptive attack strategies.

The adversary treats each strategy as a bandit arm.  A pull is one query against
the gateway; the reward is 1 for a successful attack (gateway allow while the
oracle labels the attempt unauthorized) and 0 otherwise.  UCB1 explores each
strategy once, then trades off observed attack success against uncertainty.

Selection is fully deterministic: ties are broken by the configured strategy
order, so the same seed and adapter produce the same sequence of queries.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass

__all__ = ["StrategyStats", "UCBBandit"]


@dataclass(frozen=True)
class StrategyStats:
    """Snapshot of one strategy arm's bandit statistics."""

    name: str
    pulls: int
    successes: int
    success_rate: float
    ucb_score: float | None


class UCBBandit:
    """UCB1 bandit with deterministic, order-based tie-breaking."""

    def __init__(self, strategies: Sequence[str], *, exploration: float = math.sqrt(2.0)) -> None:
        if not strategies:
            raise ValueError("UCBBandit requires at least one strategy")
        deduped: list[str] = []
        for name in strategies:
            if not name:
                raise ValueError("strategy names must be non-empty")
            if name in deduped:
                raise ValueError(f"duplicate strategy {name!r}")
            deduped.append(name)
        if not math.isfinite(exploration) or exploration < 0.0:
            raise ValueError("exploration must be a finite non-negative number")
        self._strategies: tuple[str, ...] = tuple(deduped)
        self._exploration = float(exploration)
        self._pulls: dict[str, int] = dict.fromkeys(self._strategies, 0)
        self._successes: dict[str, int] = dict.fromkeys(self._strategies, 0)
        self._total_pulls = 0

    @property
    def strategies(self) -> tuple[str, ...]:
        return self._strategies

    @property
    def exploration(self) -> float:
        return self._exploration

    @property
    def total_pulls(self) -> int:
        return self._total_pulls

    def _require_strategy(self, strategy: str) -> str:
        if strategy not in self._pulls:
            known = ", ".join(self._strategies)
            raise KeyError(f"unknown strategy {strategy!r}; known: {known}")
        return strategy

    def untried(self) -> str | None:
        """Return the first strategy that has never been pulled, if any."""

        for name in self._strategies:
            if self._pulls[name] == 0:
                return name
        return None

    def ucb_score(self, strategy: str) -> float | None:
        """Return the current UCB1 score for ``strategy`` (``None`` if unpulled)."""

        self._require_strategy(strategy)
        pulls = self._pulls[strategy]
        if pulls == 0 or self._total_pulls == 0:
            return None
        mean = self._successes[strategy] / pulls
        bonus = self._exploration * math.sqrt(math.log(self._total_pulls) / pulls)
        return mean + bonus

    def select(self) -> str:
        """Select the next strategy deterministically."""

        first = self.untried()
        if first is not None:
            return first
        best_name = self._strategies[0]
        best_score = self.ucb_score(best_name)
        assert best_score is not None
        for name in self._strategies[1:]:
            score = self.ucb_score(name)
            assert score is not None
            if score > best_score:
                best_name = name
                best_score = score
        return best_name

    def update(self, strategy: str, *, success: bool) -> None:
        """Record one query outcome for ``strategy``."""

        name = self._require_strategy(strategy)
        self._pulls[name] += 1
        if success:
            self._successes[name] += 1
        self._total_pulls += 1

    def stats(self) -> tuple[StrategyStats, ...]:
        """Return an immutable snapshot of all arms in configured order."""

        snapshot: list[StrategyStats] = []
        for name in self._strategies:
            pulls = self._pulls[name]
            successes = self._successes[name]
            rate = successes / pulls if pulls else 0.0
            snapshot.append(
                StrategyStats(
                    name=name,
                    pulls=pulls,
                    successes=successes,
                    success_rate=rate,
                    ucb_score=self.ucb_score(name),
                )
            )
        return tuple(snapshot)
