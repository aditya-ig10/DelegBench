"""Unit tests for the bounded TTL replay cache and its persistence."""

from __future__ import annotations

import json
import math
from pathlib import Path

import pytest

from delegbench.adapters.vdap.replay import ReplayCache
from tests.vdap.helpers import build_chain, fresh_request, make_adapter


def test_cache_contains_record_expiry_and_bound() -> None:
    cache = ReplayCache(ttl_seconds=10.0, max_entries=2)
    assert len(cache) == 0
    assert cache.contains("a", 100.0) is False
    cache.record("a", 100.0)
    cache.record("b", 100.0)
    assert len(cache) == 2
    assert cache.contains("a", 105.0) is True
    assert cache.entries_snapshot() == {"a": 110.0, "b": 110.0}
    cache.record("c", 101.0)
    assert len(cache) == 2
    assert cache.contains("a", 102.0) is False
    assert cache.contains("b", 102.0) is True
    assert cache.contains("c", 102.0) is True
    # At exact expiry boundary entry is expired.
    assert cache.contains("b", 110.0) is False
    assert cache.contains("c", 111.0) is False
    assert len(cache) == 0


def test_cache_evicts_earliest_expiry() -> None:
    cache = ReplayCache(ttl_seconds=10.0, max_entries=2)
    cache.record("late", 100.0)
    cache.record("early", 90.0)
    cache.record("new", 100.0)
    # "early" had the smallest expiry and is evicted despite insertion order.
    assert "early" not in cache.entries_snapshot()
    assert "late" in cache.entries_snapshot()
    assert "new" in cache.entries_snapshot()


def test_persistence_round_trip_and_restart(tmp_path: Path) -> None:
    path = tmp_path / "nested" / "replay.json"
    cache = ReplayCache(ttl_seconds=30.0, max_entries=4, state_path=path)
    cache.record("nonce-1", 100.0)
    assert path.exists()
    stored = json.loads(path.read_text(encoding="utf-8"))
    assert stored == {"v": 1, "entries": {"nonce-1": 130.0}}

    cache.restart()
    assert len(cache) == 1
    assert cache.contains("nonce-1", 110.0) is True

    reopened = ReplayCache(ttl_seconds=30.0, max_entries=4, state_path=path)
    assert reopened.contains("nonce-1", 110.0) is True


def test_restart_without_state_path_clears_cache() -> None:
    cache = ReplayCache(ttl_seconds=30.0, max_entries=4)
    cache.record("n", 100.0)
    assert len(cache) == 1
    cache.restart()
    assert len(cache) == 0


def test_restart_missing_file_clears_cache(tmp_path: Path) -> None:
    path = tmp_path / "missing.json"
    cache = ReplayCache(ttl_seconds=30.0, max_entries=4, state_path=path)
    cache.record("n", 100.0)
    assert len(cache) == 1
    path.unlink()
    cache.restart()
    assert len(cache) == 0


@pytest.mark.parametrize(
    "raw",
    [
        "not json",
        "[]",
        json.dumps({"v": 2, "entries": {"a": 1.0}}),
        json.dumps({"v": 1}),
        json.dumps({"v": 1, "entries": []}),
    ],
)
def test_corrupt_or_wrong_version_state_file_is_ignored(tmp_path: Path, raw: str) -> None:
    path = tmp_path / "state.json"
    path.write_text(raw, encoding="utf-8")
    cache = ReplayCache(ttl_seconds=10.0, max_entries=4, state_path=path)
    assert len(cache) == 0


def test_state_loading_skips_invalid_entries(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    payload = {
        "v": 1,
        "entries": {
            "good": 110.0,
            "bool-expiry": True,
            "str-expiry": "120",
            "nan-expiry": math.nan,
            "inf-expiry": math.inf,
            "null-expiry": None,
        },
    }
    path.write_text(json.dumps(payload), encoding="utf-8")
    cache = ReplayCache(ttl_seconds=10.0, max_entries=8, state_path=path)
    assert cache.entries_snapshot() == {"good": 110.0}


def test_unreadable_state_path_is_ignored(tmp_path: Path) -> None:
    path = tmp_path / "state-dir"
    path.mkdir()
    cache = ReplayCache(ttl_seconds=10.0, max_entries=4, state_path=path)
    assert len(cache) == 0


def test_adapter_restart_persists_replay_rejection(tmp_path: Path) -> None:
    path = tmp_path / "replay.json"
    adapter, clock = make_adapter("ed25519", 201, replay_state_path=path)
    chain = build_chain(adapter, 1, suite_name="ed25519", clock=clock)
    req = fresh_request(chain, "persisted")
    assert adapter.invoke(chain.holder(1), chain.token(1), req).allow is True
    assert adapter.replay_cache_size == 1
    assert path.exists()
    adapter.restart_gateway()
    assert adapter.replay_cache_size == 1
    decision = adapter.invoke(chain.holder(1), chain.token(1), req)
    assert decision.reason_code == "replay_detected"


def test_adapter_restart_without_file_clears_replay_state(tmp_path: Path) -> None:
    adapter, clock = make_adapter("ed25519", 202)
    chain = build_chain(adapter, 1, suite_name="ed25519", clock=clock)
    req = fresh_request(chain, "no-file")
    assert adapter.invoke(chain.holder(1), chain.token(1), req).allow is True
    adapter.restart_gateway()
    assert adapter.replay_cache_size == 0
    decision = adapter.invoke(chain.holder(1), chain.token(1), req)
    assert decision.allow is True


def test_adapter_loads_existing_replay_state_on_setup(tmp_path: Path) -> None:
    path = tmp_path / "replay.json"
    path.write_text(
        json.dumps({"v": 1, "entries": {"pre-seeded-nonce": 2000.0}}),
        encoding="utf-8",
    )
    adapter, clock = make_adapter(
        "ed25519",
        203,
        replay_state_path=path,
        nonce_ttl_seconds=1000.0,
    )
    chain = build_chain(adapter, 1, suite_name="ed25519", clock=clock)
    tok = chain.token(1)
    req = fresh_request(chain, "seed-nonce")
    proof = adapter.make_invocation_proof(chain.holder(1), tok, req, nonce="pre-seeded-nonce")
    decision = adapter.invoke_with_proof(chain.holder(1), tok, req, proof)
    assert decision.reason_code == "replay_detected"


def test_invalid_nonce_ttl_rejected_when_setup_builds_cache() -> None:
    from delegbench.adapters.vdap import VdapAdapter
    from tests.vdap.helpers import FixedClock

    adapter = VdapAdapter(clock=FixedClock(), nonce_ttl_seconds=0.0)
    with pytest.raises(ValueError, match="ttl_seconds"):
        adapter.setup("ed25519", 1)
