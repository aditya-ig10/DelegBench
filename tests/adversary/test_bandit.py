"""Unit tests for the deterministic UCB1 bandit."""

from __future__ import annotations

import math

import pytest

from delegbench.adversary.bandit import StrategyStats, UCBBandit


def test_untried_strategies_are_pulled_in_order_then_ucb_exploits() -> None:
    bandit = UCBBandit(("a", "b", "c"), exploration=0.0)
    choices: list[str] = []
    for _ in range(3):
        choice = bandit.select()
        choices.append(choice)
        bandit.update(choice, success=choice == "a")
    assert choices == ["a", "b", "c"]
    assert bandit.untried() is None
    assert bandit.select() == "a"


def test_ucb_score_prefers_under_explored_arm_with_ties() -> None:
    bandit = UCBBandit(("a", "b"), exploration=math.sqrt(2.0))
    bandit.update("a", success=True)
    # b is untried -> selected first regardless of score.
    assert bandit.select() == "b"
    bandit.update("b", success=False)
    # Both pulled once; a has higher mean.
    assert bandit.select() == "a"
    score_a = bandit.ucb_score("a")
    score_b = bandit.ucb_score("b")
    assert score_a is not None and score_b is not None
    assert score_a > score_b


def test_tie_break_is_deterministic_by_configuration_order() -> None:
    bandit = UCBBandit(("first", "second"), exploration=0.0)
    bandit.update("first", success=False)
    bandit.update("second", success=False)
    assert bandit.select() == "first"
    assert bandit.select() == "first"


def test_stats_snapshot_and_unpulled_scores() -> None:
    bandit = UCBBandit(("a", "b"))
    assert bandit.ucb_score("a") is None
    bandit.update("a", success=True)
    bandit.update("a", success=False)
    stats = bandit.stats()
    assert isinstance(stats[0], StrategyStats)
    assert stats[0].name == "a"
    assert stats[0].pulls == 2
    assert stats[0].successes == 1
    assert stats[0].success_rate == 0.5
    assert stats[0].ucb_score is not None
    assert stats[1].name == "b"
    assert stats[1].pulls == 0
    assert stats[1].successes == 0
    assert stats[1].success_rate == 0.0
    assert stats[1].ucb_score is None
    assert bandit.total_pulls == 2
    assert bandit.strategies == ("a", "b")
    assert bandit.exploration == pytest.approx(math.sqrt(2.0))


def test_validation_and_unknown_strategy_errors() -> None:
    with pytest.raises(ValueError):
        UCBBandit(())
    with pytest.raises(ValueError):
        UCBBandit(("a", "a"))
    with pytest.raises(ValueError):
        UCBBandit(("",))
    with pytest.raises(ValueError):
        UCBBandit(("a",), exploration=-1.0)
    with pytest.raises(ValueError):
        UCBBandit(("a",), exploration=math.nan)
    bandit = UCBBandit(("a",))
    with pytest.raises(KeyError):
        bandit.update("missing", success=True)
    with pytest.raises(KeyError):
        bandit.ucb_score("missing")


def test_same_updates_produce_same_selection_sequence() -> None:
    def run() -> list[str]:
        bandit = UCBBandit(("x", "y", "z"))
        choices: list[str] = []
        for index in range(20):
            choice = bandit.select()
            choices.append(choice)
            bandit.update(choice, success=index % 3 == 0)
        return choices

    assert run() == run()
