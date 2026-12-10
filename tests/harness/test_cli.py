"""Tests for the N13 `delegbench run` CLI and optional LLM attacker flags."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from delegbench.cli import app
from delegbench.harness.store import RunStore

runner = CliRunner()


def _base_run_args(results_dir: Path) -> list[str]:
    return [
        "run",
        "--preset",
        "custom",
        "--systems",
        "vdap",
        "--suites",
        "ed25519",
        "--seed",
        "7",
        "--n-seeds",
        "1",
        "--depth",
        "1",
        "--fan-out",
        "1",
        "--attack-mode",
        "none",
        "--results-dir",
        str(results_dir),
    ]


def test_cli_run_writes_bundle_and_reports_run(tmp_path: Path) -> None:
    results_dir = tmp_path / "cli"
    result = runner.invoke(
        app,
        [*_base_run_args(results_dir), "--no-adaptive"],
    )
    assert result.exit_code == 0, result.output
    store = RunStore(results_dir)
    runs, total = store.list_runs()
    assert total == 1
    run = runs[0]
    assert run.status.value == "completed"
    assert str(store.run_dir(run.run_id)) in result.stdout
    assert f"run_id: {run.run_id}" in result.stdout
    assert "systems: 1" in result.stdout
    summary = store.read_summary(run.run_id)
    assert summary is not None
    assert summary.config.seed == 7
    assert summary.config.workload_preset.value == "custom"
    assert summary.seeds == [7]
    assert summary.provenance.n_decisions > 0
    assert summary.adaptive == []
    assert store.read_env(run.run_id) is not None
    assert store.read_manifest(run.run_id) is not None


def test_cli_run_llm_attacker_requires_explicit_provider(tmp_path: Path) -> None:
    results_dir = tmp_path / "no-provider"
    result = runner.invoke(
        app,
        [*_base_run_args(results_dir), "--llm-attacker", "--no-adaptive"],
    )
    assert result.exit_code == 1
    assert "explicit LLMProvider" in result.output
    assert RunStore(results_dir).list_runs()[1] == 0


def test_cli_run_rejects_provider_when_attacker_disabled(tmp_path: Path) -> None:
    results_dir = tmp_path / "provider-disabled"
    result = runner.invoke(
        app,
        [
            *_base_run_args(results_dir),
            "--no-adaptive",
            "--llm-provider",
            "tests.harness.fake_llm:build_provider",
        ],
    )
    assert result.exit_code == 1
    assert "llm_attacker is disabled" in result.output
    assert RunStore(results_dir).list_runs()[1] == 0


def test_cli_run_llm_attacker_requires_adaptive_mode(tmp_path: Path) -> None:
    results_dir = tmp_path / "non-adaptive"
    result = runner.invoke(
        app,
        [
            *_base_run_args(results_dir),
            "--no-adaptive",
            "--llm-attacker",
            "--llm-provider",
            "tests.harness.fake_llm:build_provider",
        ],
    )
    assert result.exit_code == 1
    assert "include_adaptive" in result.output
    assert RunStore(results_dir).list_runs()[1] == 0


def test_cli_run_with_explicit_provider_guides_adaptive_curve(tmp_path: Path) -> None:
    results_dir = tmp_path / "with-provider"
    result = runner.invoke(
        app,
        [
            *_base_run_args(results_dir),
            "--include-adaptive",
            "--adaptive-budgets",
            "2",
            "--llm-attacker",
            "--llm-provider",
            "tests.harness.fake_llm:build_provider",
        ],
    )
    assert result.exit_code == 0, result.output
    store = RunStore(results_dir)
    runs, total = store.list_runs()
    assert total == 1
    summary = store.read_summary(runs[0].run_id)
    assert summary is not None
    assert len(summary.adaptive) == 1
    point = summary.adaptive[0].points[0]
    assert point.queries == 2
    assert point.attempts == 2
    assert [item.strategy for item in point.strategy_breakdown] == ["suite_downgrade"]
    assert point.strategy_breakdown[0].attempts == 2


@pytest.mark.parametrize(
    ("provider_spec", "expected"),
    [
        ("missing-colon", "MODULE:FACTORY"),
        ("definitely_missing_module_xyz:factory", "cannot import llm_provider module"),
        ("tests.harness.fake_llm:no_such_factory", "not found"),
    ],
)
def test_cli_run_rejects_bad_provider_spec(
    tmp_path: Path, provider_spec: str, expected: str
) -> None:
    results_dir = tmp_path / "bad-provider"
    result = runner.invoke(
        app,
        [
            *_base_run_args(results_dir),
            "--include-adaptive",
            "--llm-attacker",
            "--llm-provider",
            provider_spec,
        ],
    )
    assert result.exit_code == 1
    assert expected in result.output
    assert RunStore(results_dir).list_runs()[1] == 0


@pytest.mark.parametrize(
    "extra_args",
    [
        ["--preset", "nonsense"],
        ["--attack-mode", "selected"],
        ["--narrowing-strategy", "random"],
        ["--adaptive-budgets", "0"],
    ],
)
def test_cli_run_rejects_invalid_options(tmp_path: Path, extra_args: list[str]) -> None:
    results_dir = tmp_path / "invalid"
    result = runner.invoke(
        app,
        [*_base_run_args(results_dir), "--no-adaptive", *extra_args],
    )
    assert result.exit_code != 0
    assert RunStore(results_dir).list_runs()[1] == 0


def test_cli_run_rejects_seed_range_overflow(tmp_path: Path) -> None:
    results_dir = tmp_path / "seed-overflow"
    result = runner.invoke(
        app,
        [
            "run",
            "--preset",
            "custom",
            "--systems",
            "vdap",
            "--suites",
            "ed25519",
            "--seed",
            str(2**31 - 1),
            "--n-seeds",
            "2",
            "--attack-mode",
            "none",
            "--no-adaptive",
            "--results-dir",
            str(results_dir),
        ],
    )
    assert result.exit_code == 1
    assert "seed + n_seeds - 1" in result.output
    assert RunStore(results_dir).list_runs()[1] == 0
