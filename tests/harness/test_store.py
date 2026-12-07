"""Tests for the filesystem results bundle store and manifest digests."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from contracts.enums import DecisionValue, OracleLabel, RunStatus
from contracts.models import DecisionRecord, RunConfig, RunInfo
from contracts.results import (
    AuditCompleteness,
    EnvInfo,
    HardwareInfo,
    Provenance,
    RateEstimate,
    ResultsBundleManifest,
    ResultsSummary,
    RevocationMetric,
    SystemResult,
)

from delegbench.harness.store import RunStore, results_root


def _config() -> RunConfig:
    return RunConfig(
        systems=["vdap"],
        suites=["ed25519"],
        depth=1,
        fan_out=1,
        seed=0,
        n_seeds=1,
    )


def _env(timestamp: str = "2026-01-01T00:00:00Z") -> EnvInfo:
    return EnvInfo(
        schema_version=1,
        timestamp=timestamp,
        os="test-os",
        os_release="1",
        python_version="3.12.0",
        python_implementation="CPython",
        platform_arch="test-arch",
        hardware=HardwareInfo(cpu="test-cpu", physical_cores=1, logical_cores=2),
        libraries={"cryptography": "test"},
        seeds=[0],
        pqc_suites=["ed25519"],
        profile="host",
    )


def _summary(run_id: str, config: RunConfig) -> ResultsSummary:
    system = SystemResult(
        system="vdap",
        version="1.0.0",
        reimplementation=False,
        capabilities=[],
        detection_all=RateEstimate(
            successes=0,
            trials=0,
            rate=None,
            ci_low=None,
            ci_high=None,
            ci_method="none",
        ),
        false_denial=RateEstimate(
            successes=0,
            trials=1,
            rate=0.0,
            ci_low=0.0,
            ci_high=0.9,
            ci_method="wilson",
        ),
        revocation=RevocationMetric(events=0, observed=0),
        audit=AuditCompleteness(
            complete=True,
            reconstructable_chains=1,
            total_chains=1,
            ratio=1.0,
        ),
    )
    return ResultsSummary(
        schema_version=1,
        run_id=run_id,
        generated_at="2026-01-01T00:00:00Z",
        config=config,
        seeds=[0],
        systems=[system],
        provenance=Provenance(
            run_id=run_id,
            seeds=[0],
            n_decisions=1,
            git_commit=None,
            simulated=True,
            generated_at="2026-01-01T00:00:00Z",
        ),
    )


def _record(
    request_id: str,
    *,
    system: str = "vdap",
    attack_id: str | None = None,
) -> DecisionRecord:
    return DecisionRecord(
        request_id=request_id,
        system=system,
        suite="ed25519",
        attack_id=attack_id,
        oracle_label=OracleLabel.AUTHORIZED,
        decision=DecisionValue.ALLOW,
        reason_code="allowed",
        latency_ns=123,
        token_bytes=456,
        chain_depth=1,
        link_bytes=[10, 20],
        run_id="run-test",
        seed=0,
        workload_case="authorized_normal",
    )


def test_results_root_uses_env_or_default(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("DELEGBENCH_RESULTS_DIR", raising=False)
    assert results_root() == Path("results")
    configured = tmp_path / "custom-results"
    monkeypatch.setenv("DELEGBENCH_RESULTS_DIR", str(configured))
    assert results_root() == configured


def test_create_get_list_and_index_run_info(tmp_path: Path) -> None:
    store = RunStore(tmp_path / "results")
    config = _config()
    first = store.create_run(config, run_id="run-first")
    assert first.status is RunStatus.QUEUED
    assert first.run_id == "run-first"
    assert first.progress == 0.0
    assert first.started_at is None
    assert first.finished_at is None
    assert store.run_info_path("run-first").exists()
    assert store.get_run("run-first") == first
    assert store.get_run("missing") is None

    # Make ordering deterministic regardless of clock resolution.
    older = first.model_copy(update={"created_at": "2025-01-01T00:00:00Z"})
    newer = store.create_run(config, run_id="run-second").model_copy(
        update={"created_at": "2026-01-01T00:00:00Z"}
    )
    store.save_run(older)
    store.save_run(newer)
    # Non-run directories/files must not break listing.
    (store.root / "stray-dir").mkdir()
    (store.root / "README.txt").write_text("not a run", encoding="utf-8")
    corrupt_dir = store.root / "run-corrupt"
    corrupt_dir.mkdir()
    (corrupt_dir / "run.json").write_text("{not json", encoding="utf-8")

    runs, total = store.list_runs()
    assert total == 2
    assert [run.run_id for run in runs] == ["run-second", "run-first"]
    page, page_total = store.list_runs(limit=1, offset=1)
    assert page_total == 2
    assert [run.run_id for run in page] == ["run-first"]
    assert store.list_runs(limit=1, offset=10) == ([], 2)

    # Corrupt run.json is rejected rather than guessed from the SQLite index.
    assert store.get_run("run-corrupt") is None


def test_save_and_read_env_and_summary_roundtrip(tmp_path: Path) -> None:
    store = RunStore(tmp_path)
    config = _config()
    store.create_run(config, run_id="run-a")
    env = _env()
    store.save_env("run-a", env)
    assert store.read_env("run-a") == env
    assert store.read_env("missing") is None

    summary = _summary("run-a", config)
    store.save_summary("run-a", summary)
    assert store.read_summary("run-a") == summary
    assert store.read_summary("missing") is None

    store.env_path("run-a").write_text("broken", encoding="utf-8")
    store.summary_path("run-a").write_text("broken", encoding="utf-8")
    assert store.read_env("run-a") is None
    assert store.read_summary("run-a") is None


def test_decisions_roundtrip_filtering_pagination_and_bad_lines(tmp_path: Path) -> None:
    store = RunStore(tmp_path)
    store.create_run(_config(), run_id="run-d")
    records = [
        _record("req-1"),
        _record("req-2", attack_id="scope_widening"),
        _record("req-3", system="macaroon"),
    ]
    path = store.write_decisions("run-d", records)
    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3
    for line, expected in zip(lines, records, strict=True):
        assert json.loads(line) == expected.model_dump(mode="json")

    all_items, total = store.get_decisions("run-d", limit=100)
    assert total == 3
    assert all_items == records

    page, page_total = store.get_decisions("run-d", offset=1, limit=1)
    assert page_total == 3
    assert page == [records[1]]

    attack_items, attack_total = store.get_decisions("run-d", attack_id="scope_widening")
    assert attack_total == 1
    assert attack_items == [records[1]]

    system_items, system_total = store.get_decisions("run-d", system="macaroon")
    assert system_total == 1
    assert system_items == [records[2]]

    # Corrupt/blank lines are skipped instead of crashing paging.
    path.write_text(
        lines[0] + "\n\nnot-json\n" + json.dumps({"bad": True}) + "\n" + lines[2] + "\n",
        encoding="utf-8",
    )
    recovered, recovered_total = store.get_decisions("run-d")
    assert recovered_total == 2
    assert [item.request_id for item in recovered] == ["req-1", "req-3"]
    assert store.get_decisions("missing") == ([], 0)


def test_read_events_from_seq_skips_malformed_entries(tmp_path: Path) -> None:
    store = RunStore(tmp_path)
    store.create_run(_config(), run_id="run-e")
    event0 = {"run_id": "run-e", "seq": 0, "type": "run_started", "payload": {}}
    event2 = {"run_id": "run-e", "seq": 2, "type": "run_finished", "payload": {}}
    store.events_path("run-e").write_text(
        "\n".join(
            [
                json.dumps(event0),
                "",
                "not json",
                json.dumps([1, 2, 3]),
                json.dumps({"run_id": "run-e", "seq": "not-an-int"}),
                json.dumps(event2),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    assert store.read_events("run-e") == [event0, event2]
    assert store.read_events("run-e", from_seq=1) == [event2]
    assert store.read_events("run-e", from_seq=3) == []
    assert store.read_events("missing") == []


def test_write_manifest_digests_sizes_and_missing_files(tmp_path: Path) -> None:
    store = RunStore(tmp_path)
    config = _config()
    store.create_run(config, run_id="run-m")
    store.save_env("run-m", _env())
    store.save_summary("run-m", _summary("run-m", config))
    store.write_decisions("run-m", [_record("req-1")])
    store.events_path("run-m").write_text('{"seq":0}\n', encoding="utf-8")

    # run_finished + completed RunInfo must exist before manifest in a real bundle.
    final_info = RunInfo(
        run_id="run-m",
        config=config,
        status=RunStatus.COMPLETED,
        created_at="2026-01-01T00:00:00Z",
        started_at="2026-01-01T00:00:01Z",
        finished_at="2026-01-01T00:00:02Z",
        progress=1.0,
    )
    store.save_run(final_info)

    manifest = store.write_manifest("run-m")
    assert isinstance(manifest, ResultsBundleManifest)
    assert manifest.schema_version == 1
    assert manifest.run_id == "run-m"
    expected = {
        "summary.json": "json",
        "env.json": "json",
        "events.ndjson": "ndjson",
        "decisions.ndjson": "ndjson",
        "run.json": "json",
    }
    assert [item.path for item in manifest.files] == list(expected)
    for item in manifest.files:
        path = store.run_dir("run-m") / item.path
        raw = path.read_bytes()
        assert item.format == expected[item.path]
        assert item.size_bytes == len(raw)
        assert item.sha256 == hashlib.sha256(raw).hexdigest()
    assert store.read_manifest("run-m") == manifest
    assert store.manifest_path("run-m").exists()
    assert not any(path.name.endswith(".tmp") for path in store.run_dir("run-m").iterdir())

    # Optional files absent from disk are omitted instead of hashed as empty files.
    (store.run_dir("run-m") / "events.ndjson").unlink()
    revised = store.write_manifest("run-m")
    assert "events.ndjson" not in {item.path for item in revised.files}

    store.manifest_path("run-m").write_text("{broken", encoding="utf-8")
    assert store.read_manifest("run-m") is None
    assert store.read_manifest("missing") is None


def test_finalize_completed_run_publishes_matching_manifest_before_status(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from delegbench.harness import store as store_module

    store = RunStore(tmp_path)
    config = _config()
    created = store.create_run(config, run_id="run-final")
    final_info = created.model_copy(
        update={
            "status": RunStatus.COMPLETED,
            "started_at": "2026-01-01T00:00:01Z",
            "finished_at": "2026-01-01T00:00:02Z",
            "progress": 1.0,
        }
    )
    original_write = store_module._atomic_write_text
    observed: list[str] = []

    def spy(path: Path, text: str) -> None:
        if path.name == "run.json" and '"status": "completed"' in text:
            observed.append(text)
            manifest = store.read_manifest("run-final")
            assert manifest is not None
            entry = next(item for item in manifest.files if item.path == "run.json")
            raw = text.encode("utf-8")
            assert entry.size_bytes == len(raw)
            assert entry.sha256 == hashlib.sha256(raw).hexdigest()
            current = store.get_run("run-final")
            assert current is not None
            assert current.status is not RunStatus.COMPLETED
        original_write(path, text)

    monkeypatch.setattr(store_module, "_atomic_write_text", spy)
    manifest = store.finalize_completed_run(final_info)
    assert len(observed) == 1
    assert store.read_manifest("run-final") == manifest
    final = store.get_run("run-final")
    assert final is not None
    assert final.status is RunStatus.COMPLETED
    entry = next(item for item in manifest.files if item.path == "run.json")
    raw = store.run_info_path("run-final").read_bytes()
    assert entry.size_bytes == len(raw)
    assert entry.sha256 == hashlib.sha256(raw).hexdigest()


def test_write_decisions_replaces_atomically_without_temp_files(tmp_path: Path) -> None:
    store = RunStore(tmp_path)
    store.create_run(_config(), run_id="run-a")
    store.write_decisions("run-a", [_record("one")])
    store.write_decisions("run-a", [_record("two"), _record("three")])
    items, total = store.get_decisions("run-a")
    assert total == 2
    assert [item.request_id for item in items] == ["two", "three"]
    assert not any(path.name.endswith(".tmp") for path in store.run_dir("run-a").iterdir())
