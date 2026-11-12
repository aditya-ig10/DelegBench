"""RNG stream tests: determinism, independence, order independence, no global state."""

from __future__ import annotations

import random

import pytest

from delegbench.sim import RngRegistry, derive_rng, derive_seed


def test_derive_seed_deterministic_and_sensitive_to_inputs() -> None:
    base = derive_seed(42, "workload", "a")
    assert base == derive_seed(42, "workload", "a")
    assert base != derive_seed(42, "workload", "b")
    assert base != derive_seed(43, "workload", "a")
    assert base != derive_seed(42, "network", "a")
    assert derive_seed(-1, "x") != derive_seed(1, "x")
    assert derive_seed(42, "a|b", "c") != derive_seed(42, "a", "b|c")


def test_rng_stream_same_seed_same_sequence() -> None:
    first = derive_rng(7, "workload")
    second = derive_rng(7, "workload")
    assert [first.random() for _ in range(10)] == [second.random() for _ in range(10)]
    assert [first.randint(0, 1000) for _ in range(10)] == [
        second.randint(0, 1000) for _ in range(10)
    ]


def test_rng_streams_are_independent_by_component_and_name() -> None:
    seeds = [
        tuple(derive_rng(7, component).random() for _ in range(3))
        for component in ("network", "workload", "jitter")
    ]
    assert len(set(seeds)) == 3
    named_a = derive_rng(8, "workload", "a").random()
    named_b = derive_rng(8, "workload", "b").random()
    unnamed = derive_rng(8, "workload").random()
    assert len({named_a, named_b, unnamed}) == 3


def test_registry_order_independent_and_cached() -> None:
    first_registry = RngRegistry(99)
    stream_a = first_registry.stream("workload")
    stream_b = first_registry.stream("network")
    assert first_registry.stream("workload") is stream_a
    values_a = [stream_a.random() for _ in range(5)]
    values_b = [stream_b.random() for _ in range(5)]

    second_registry = RngRegistry(99)
    other_b = second_registry.stream("network")
    other_b_values = [other_b.random() for _ in range(5)]
    other_a_values = [second_registry.stream("workload").random() for _ in range(5)]
    assert other_a_values == values_a
    assert other_b_values == values_b
    assert first_registry.seed == 99


def test_rng_does_not_touch_global_random_state() -> None:
    random.seed(123)
    before = random.getstate()
    stream = derive_rng(5, "component")
    _ = stream.random()
    assert random.getstate() == before
    registry = RngRegistry(5)
    _ = registry.stream("component").random()
    assert random.getstate() == before


def test_empty_component_rejected() -> None:
    with pytest.raises(ValueError):
        derive_rng(1, "")
    with pytest.raises(ValueError):
        RngRegistry(1).stream("")
