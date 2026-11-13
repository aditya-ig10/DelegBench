"""Network model tests: latency, jitter, bandwidth, partitions, offline windows, policy."""

from __future__ import annotations

import random

import pytest

from delegbench.sim import (
    LinkProfile,
    NetworkConfig,
    NullNetwork,
    OfflineWindow,
    OutagePolicy,
    PartitionWindow,
    SimNetwork,
    derive_rng,
)


def test_zero_latency_default_and_bandwidth() -> None:
    network = SimNetwork()
    result = network.transmit("a", "b", now=1.0, size_bytes=1000)
    assert result.dropped is False
    assert result.delay_s == 0.0
    assert result.arrival_time == 1.0

    config = NetworkConfig(default_profile=LinkProfile(latency_s=0.1, bandwidth_bps=8000.0))
    network = SimNetwork(config)
    result = network.transmit("a", "b", now=1.0, size_bytes=1000)
    assert result.delay_s == pytest.approx(0.1 + 1.0)
    assert result.arrival_time == pytest.approx(2.1)
    assert result.outage is None
    assert result.waited_s == 0.0


def test_link_profiles_are_directed_and_override_default() -> None:
    config = NetworkConfig(
        default_profile=LinkProfile(latency_s=1.0),
        link_profiles={("fast", "slow"): LinkProfile(latency_s=0.01)},
    )
    network = SimNetwork(config)
    forward = network.transmit("fast", "slow", now=0.0)
    backward = network.transmit("slow", "fast", now=0.0)
    assert forward.delay_s == pytest.approx(0.01)
    assert backward.delay_s == pytest.approx(1.0)


def test_jitter_is_deterministic_given_rng_and_requires_rng() -> None:
    with pytest.raises(ValueError):
        SimNetwork(NetworkConfig(default_profile=LinkProfile(jitter_s=0.1)))
    config = NetworkConfig(default_profile=LinkProfile(latency_s=0.5, jitter_s=0.1))
    first = SimNetwork(config, rng=derive_rng(42, "network"))
    second = SimNetwork(config, rng=derive_rng(42, "network"))
    third = SimNetwork(config, rng=derive_rng(43, "network"))
    delays_first = [first.transmit("a", "b", now=0.0).delay_s for _ in range(10)]
    delays_second = [second.transmit("a", "b", now=0.0).delay_s for _ in range(10)]
    delays_third = [third.transmit("a", "b", now=0.0).delay_s for _ in range(10)]
    assert delays_first == delays_second
    assert delays_first != delays_third
    assert all(delay is not None and 0.4 <= delay <= 0.6 for delay in delays_first)


def test_jitter_never_produces_negative_delay() -> None:
    config = NetworkConfig(default_profile=LinkProfile(latency_s=0.0, jitter_s=0.5))
    network = SimNetwork(config, rng=random.Random(3))
    for _ in range(50):
        result = network.transmit("a", "b", now=0.0)
        assert result.delay_s is not None
        assert result.delay_s >= 0.0


def test_partition_window_drop_semantics() -> None:
    network = SimNetwork(
        NetworkConfig(
            default_profile=LinkProfile(latency_s=0.1),
            partitions=(PartitionWindow(a="a", b="b", start_s=1.0, end_s=3.0),),
        )
    )
    blocked = network.transmit("a", "b", now=2.0)
    assert blocked.dropped is True
    assert blocked.delay_s is None
    assert blocked.arrival_time is None
    assert blocked.outage == "partition"
    assert network.transmit("b", "a", now=2.0).dropped is True
    assert network.transmit("a", "c", now=2.0).dropped is False
    assert network.transmit("a", "b", now=0.99).dropped is False
    assert network.transmit("a", "b", now=3.0).dropped is False


def test_directed_partition_and_node_isolation() -> None:
    directed = PartitionWindow(a="a", b="b", start_s=0.0, end_s=5.0, directed=True)
    network = SimNetwork(NetworkConfig(partitions=(directed, PartitionWindow("c", None, 0.0, 5.0))))
    assert network.transmit("a", "b", now=1.0).dropped is True
    assert network.transmit("b", "a", now=1.0).dropped is False
    assert network.transmit("d", "c", now=1.0).dropped is True
    assert network.transmit("c", "e", now=1.0).dropped is True
    assert network.transmit("d", "e", now=1.0).dropped is False


def test_offline_window_drop_semantics() -> None:
    network = SimNetwork(
        NetworkConfig(
            offline_windows=(OfflineWindow("node-a", 5.0, 8.0),),
            default_profile=LinkProfile(latency_s=0.2),
        )
    )
    result = network.transmit("node-a", "other", now=6.0)
    assert result.dropped is True
    assert result.outage == "offline"
    assert network.transmit("other", "node-a", now=6.0).dropped is True
    assert network.transmit("other", "third", now=6.0).dropped is False
    assert network.transmit("node-a", "other", now=8.0).dropped is False


def test_defer_policy_waits_for_outage_end_then_applies_delay() -> None:
    config = NetworkConfig(
        default_profile=LinkProfile(latency_s=0.5),
        partitions=(PartitionWindow("a", "b", 1.0, 4.0),),
        offline_windows=(OfflineWindow("a", 0.0, 2.0),),
        outage_policy=OutagePolicy.DEFER,
    )
    network = SimNetwork(config)
    result = network.transmit("a", "b", now=0.5, size_bytes=0)
    assert result.dropped is False
    assert result.waited_s == pytest.approx(3.5)
    assert result.delay_s == pytest.approx(4.0)
    assert result.arrival_time == pytest.approx(4.5)
    assert result.outage in {"partition", "offline"}

    later = network.transmit("a", "b", now=5.0)
    assert later.waited_s == 0.0
    assert later.delay_s == pytest.approx(0.5)
    assert later.outage is None


def test_defer_policy_chains_overlapping_windows() -> None:
    config = NetworkConfig(
        partitions=(
            PartitionWindow("a", "b", 0.0, 2.0),
            PartitionWindow("a", "b", 1.5, 5.0),
        ),
        outage_policy=OutagePolicy.DEFER,
    )
    network = SimNetwork(config)
    result = network.transmit("a", "b", now=0.0)
    assert result.dropped is False
    assert result.waited_s == pytest.approx(5.0)
    assert result.arrival_time == pytest.approx(5.0)


def test_runtime_window_registration_and_validation() -> None:
    network = SimNetwork()
    network.add_partition("x", "y", 2.0, 3.0)
    network.add_offline_window("z", 4.0, 5.0)
    assert network.transmit("x", "y", now=2.5).dropped is True
    assert network.transmit("z", "q", now=4.5).dropped is True
    with pytest.raises(ValueError):
        network.transmit("a", "b", now=0.0, size_bytes=-1)
    with pytest.raises(ValueError):
        network.transmit("a", "b", now=float("nan"))
    with pytest.raises(ValueError):
        PartitionWindow("", "b", 0.0, 1.0)
    with pytest.raises(ValueError):
        PartitionWindow("a", "b", 2.0, 1.0)
    with pytest.raises(ValueError):
        OfflineWindow("", 0.0, 1.0)
    with pytest.raises(ValueError):
        LinkProfile(latency_s=-1.0)
    with pytest.raises(ValueError):
        LinkProfile(bandwidth_bps=0.0)
    with pytest.raises(ValueError):
        OutagePolicy("bogus")


def test_null_network_always_delivers_immediately() -> None:
    network = NullNetwork()
    result = network.transmit("any", "where", now=7.5, size_bytes=999)
    assert result.dropped is False
    assert result.delay_s == 0.0
    assert result.arrival_time == 7.5
    assert result.outage is None
