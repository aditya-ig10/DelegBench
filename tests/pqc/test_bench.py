"""Benchmark contract validation, JSON writing, profiles and CLI tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from contracts.pqc import PqcBenchmarkRequest, PqcBenchmarkResult
from typer.testing import CliRunner

from delegbench.cli import app
from delegbench.pqc import bench, kem
from delegbench.pqc.bench import percentile_nearest_rank, run_benchmark, timing_stats
from delegbench.pqc.errors import UnknownSuiteError
from delegbench.pqc.registry import SUITE_IDS


def test_timing_helpers() -> None:
    stats = timing_stats([1, 2, 3, 4, 5])
    assert stats.median_ns == 3.0
    assert stats.p99_ns == 5.0
    assert stats.mean_ns == 3.0
    assert stats.iterations == 5
    assert percentile_nearest_rank([10, 20, 30, 40, 50], 50.0) == 30.0
    assert percentile_nearest_rank([10, 20, 30, 40, 50], 99.0) == 50.0
    with pytest.raises(ValueError):
        timing_stats([])
    with pytest.raises(ValueError):
        percentile_nearest_rank([], 99.0)
    with pytest.raises(ValueError):
        percentile_nearest_rank([1], 0.0)


def test_run_benchmark_for_all_suites_validates_against_contract() -> None:
    request = PqcBenchmarkRequest(iterations=1, warmup=0, max_depth=2, seed=7, profile="host")
    result = run_benchmark(request, slow_suite_iterations=1, chain_verify_samples=2)
    assert isinstance(result, PqcBenchmarkResult)
    assert result.schema_version == 1
    assert result.benchmark_id.startswith("pqc-")
    assert result.generated_at
    assert result.request == request
    assert [suite.suite_id for suite in result.suites] == list(SUITE_IDS)

    expected_sig_sizes = {
        "ed25519": 64,
        "mldsa44": 2420,
        "mldsa65": 3309,
        "mldsa87": 4627,
        "hybrid-ed25519-mldsa65": 3381,
        "slhdsa-sha2-128s": 7856,
    }
    expected_pk_sizes = {
        "ed25519": 32,
        "mldsa44": 1312,
        "mldsa65": 1952,
        "mldsa87": 2592,
        "hybrid-ed25519-mldsa65": 1992,
        "slhdsa-sha2-128s": 32,
    }
    for suite_result in result.suites:
        assert suite_result.sizes.sig_bytes == expected_sig_sizes[suite_result.suite_id]
        assert suite_result.sizes.pk_bytes == expected_pk_sizes[suite_result.suite_id]
        assert suite_result.timings.keygen.iterations == 1
        assert suite_result.timings.sign.iterations == 1
        assert suite_result.timings.verify.iterations == 1
        for timing in (
            suite_result.timings.keygen,
            suite_result.timings.sign,
            suite_result.timings.verify,
        ):
            assert timing.median_ns >= 0
            assert timing.p99_ns >= timing.median_ns
            assert timing.mean_ns is not None and timing.mean_ns >= 0
        assert suite_result.verifications_per_second > 0
        depths = suite_result.token_growth_by_depth
        assert [d.depth for d in depths] == [1, 2]
        assert depths[0].token_bytes > 0
        assert depths[1].token_bytes > depths[0].token_bytes
        assert depths[0].per_hop_delta_bytes == depths[0].token_bytes
        assert depths[1].per_hop_delta_bytes is not None
        assert depths[1].per_hop_delta_bytes == depths[1].token_bytes - depths[0].token_bytes
        for depth in depths:
            assert depth.n == 2
            assert depth.verify_p99_ns >= depth.verify_p50_ns >= 0

    assert result.kem is not None
    assert result.kem.name == "x25519-mlkem768"
    assert result.kem.components == list(kem.KEM_COMPONENTS)
    assert result.kem.sizes == kem.kem_sizes()
    assert result.kem.encapsulate.iterations == 1
    assert result.kem.decapsulate.iterations == 1
    assert result.kem.seal is not None and result.kem.seal.iterations == 1
    assert result.kem.open is not None and result.kem.open.iterations == 1

    env = result.env
    assert env.pqc_backend == "liboqs"
    assert env.liboqs_version
    assert "ML-DSA-44" in env.sig_mechanisms
    assert "ML-DSA-65" in env.sig_mechanisms
    assert "ML-DSA-87" in env.sig_mechanisms
    assert "SLH_DSA_PURE_SHA2_128S" in env.sig_mechanisms
    assert "ML-KEM-768" in env.kem_mechanisms
    assert env.pqc_suites == list(SUITE_IDS)
    assert env.seeds == [7]
    assert env.profile == "host"
    assert env.simulated is True
    assert "cryptography" in env.libraries
    assert "liboqs-python" in env.libraries
    assert "liboqs" in env.libraries
    assert env.platform_arch
    assert env.hardware.platform


def test_write_benchmark_result_round_trips_json(tmp_path: Path) -> None:
    request = PqcBenchmarkRequest(
        suites=["ed25519"],
        iterations=1,
        warmup=0,
        max_depth=1,
        seed=3,
        profile="edge",
    )
    result = run_benchmark(request)
    assert result.request.suites == ["ed25519"]
    assert [suite.suite_id for suite in result.suites] == ["ed25519"]
    assert result.env.profile == "edge"
    assert result.env.seeds == [3]
    output = tmp_path / "nested" / "pqc.json"
    returned = bench.write_benchmark_result(result, output)
    assert returned == output
    assert output.exists()
    raw = output.read_text(encoding="utf-8")
    assert raw.endswith("\n")
    loaded = PqcBenchmarkResult.model_validate(json.loads(raw))
    assert loaded.request.suites == ["ed25519"]
    assert loaded.suites[0].suite_id == "ed25519"


def test_unknown_suite_fails_before_benchmarking() -> None:
    request = PqcBenchmarkRequest(suites=["not-a-suite"], iterations=1, warmup=0, max_depth=1)
    with pytest.raises(UnknownSuiteError):
        run_benchmark(request)


def test_slow_suite_iteration_cap_is_reported_honestly() -> None:
    request = PqcBenchmarkRequest(
        suites=["slhdsa-sha2-128s"],
        iterations=7,
        warmup=0,
        max_depth=1,
        seed=11,
    )
    result = run_benchmark(request, slow_suite_iterations=1, chain_verify_samples=1)
    assert result.request.iterations == 7
    suite_result = result.suites[0]
    assert suite_result.timings.keygen.iterations == 1
    assert suite_result.timings.sign.iterations == 1
    assert suite_result.timings.verify.iterations == 1
    assert suite_result.token_growth_by_depth[0].n == 1


def test_cli_pqc_bench_quick_writes_json(tmp_path: Path) -> None:
    runner = CliRunner()
    output = tmp_path / "pqc-cli.json"
    result = runner.invoke(
        app,
        [
            "pqc-bench",
            "--quick",
            "--suites",
            "ed25519",
            "--max-depth",
            "2",
            "--profile",
            "default",
            "--output",
            str(output),
        ],
    )
    assert result.exit_code == 0, result.output
    assert output.exists()
    assert str(output) in result.stdout
    payload = PqcBenchmarkResult.model_validate(json.loads(output.read_text(encoding="utf-8")))
    assert payload.request.iterations == 25
    assert payload.request.warmup == 3
    assert payload.request.profile == "host"
    assert payload.suites[0].timings.sign.iterations == 25
    assert payload.env.profile == "host"


def test_cli_pqc_bench_default_output_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()
    result = runner.invoke(
        app,
        [
            "pqc-bench",
            "--quick",
            "--suites",
            "ed25519",
            "--max-depth",
            "1",
            "--iterations",
            "2",
            "--warmup",
            "0",
        ],
    )
    assert result.exit_code == 0, result.output
    output = tmp_path / "results" / "pqc-bench-quick.json"
    assert output.exists()
    assert "results/pqc-bench-quick.json" in result.stdout
    payload = PqcBenchmarkResult.model_validate(json.loads(output.read_text(encoding="utf-8")))
    assert payload.request.iterations == 2
    assert payload.request.warmup == 0


def test_cli_rejects_bad_profile_and_unknown_suite(tmp_path: Path) -> None:
    runner = CliRunner()
    output = tmp_path / "never.json"
    bad_profile = runner.invoke(
        app,
        [
            "pqc-bench",
            "--quick",
            "--profile",
            "laptop",
            "--suites",
            "ed25519",
            "--output",
            str(output),
        ],
    )
    assert bad_profile.exit_code != 0
    assert not output.exists()

    unknown = runner.invoke(
        app,
        [
            "pqc-bench",
            "--quick",
            "--suites",
            "dilithium3",
            "--output",
            str(output),
        ],
    )
    assert unknown.exit_code == 1
    assert "unknown suite" in unknown.output
    assert not output.exists()
