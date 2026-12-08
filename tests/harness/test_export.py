"""Tests for N20 report exports: LaTeX tables, SVG figures and documents."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
from contracts.enums import AttackClassId, Capability, WorkloadPreset
from contracts.models import AttackInfo, AttackToggles, RunConfig
from contracts.results import (
    AdaptiveCurve,
    AdaptiveCurvePoint,
    AttackDetectionMetric,
    AuditCompleteness,
    EdgeCaseFalseDenial,
    EnvInfo,
    HardwareInfo,
    LatencyByDepth,
    Provenance,
    RateEstimate,
    ResultsSummary,
    RevocationMetric,
    SystemResult,
    TokenBytesByDepth,
)
from typer.testing import CliRunner

from delegbench.cli import app
from delegbench.harness.export import generate_report
from delegbench.harness.store import RunStore

runner = CliRunner()

_RUN_ID = "run-report-test"


def _rate(
    successes: int, trials: int, low: float | None = None, high: float | None = None
) -> RateEstimate:
    if trials == 0:
        return RateEstimate(successes=0, trials=0, ci_method="none")
    return RateEstimate(
        successes=successes,
        trials=trials,
        rate=successes / trials,
        ci_low=low,
        ci_high=high,
        ci_method="wilson" if low is not None else "none",
    )


def _summary(*, empty: bool = False) -> ResultsSummary:
    config = RunConfig(
        systems=["vdap", "a1"],
        suites=["ed25519"],
        workload_preset=WorkloadPreset.QUICK,
        depth=2,
        fan_out=2,
        seed=0,
        n_seeds=1,
        attack_toggles=AttackToggles(
            mode="all",
            include_adaptive=not empty,
            adaptive_budgets=[10, 100],
        ),
    )
    if empty:
        return ResultsSummary(
            run_id=_RUN_ID,
            generated_at="2026-01-02T03:04:05Z",
            config=config,
            seeds=[0],
            systems=[],
            provenance=Provenance(
                run_id=_RUN_ID,
                seeds=[0],
                n_decisions=0,
                git_commit="abc123",
                simulated=True,
                generated_at="2026-01-02T03:04:05Z",
            ),
        )
    attacks = [
        AttackInfo(
            id="scope_widening",
            class_id=AttackClassId.SCOPE_WIDENING,
            class_number=1,
            description="Widen scope.",
            required_defense_cap=Capability.ATTENUATION,
        ),
        AttackInfo(
            id="forged_signature",
            class_id=AttackClassId.FORGED_SIGNATURE,
            class_number=3,
            description="Post-freeze separation check.",
            required_defense_cap=Capability.PQC,
            post_freeze=True,
        ),
        AttackInfo(
            id="replay_same_resource",
            class_id=AttackClassId.REPLAY,
            class_number=4,
            description="Replay.",
            required_defense_cap=Capability.REPLAY_PROTECTION,
        ),
    ]
    vdap = SystemResult(
        system="vdap",
        version="1.0.0",
        reimplementation=False,
        capabilities=[Capability.ATTENUATION, Capability.PQC],
        detection_all=_rate(4, 5, 0.376, 0.964),
        detection_in_scope=_rate(4, 5, 0.376, 0.964),
        by_attack=[
            AttackDetectionMetric(
                attack_id="scope_widening",
                class_id=AttackClassId.SCOPE_WIDENING,
                required_defense_cap=Capability.ATTENUATION,
                cap_claimed=True,
                all_attacks=_rate(4, 5, 0.376, 0.964),
                in_scope=_rate(4, 5, 0.376, 0.964),
            ),
            AttackDetectionMetric(
                attack_id="forged_signature",
                class_id=AttackClassId.FORGED_SIGNATURE,
                required_defense_cap=Capability.PQC,
                cap_claimed=True,
                all_attacks=_rate(5, 5, 0.566, 1.0),
                in_scope=_rate(5, 5, 0.566, 1.0),
            ),
            AttackDetectionMetric(
                attack_id="replay_same_resource",
                class_id=AttackClassId.REPLAY,
                required_defense_cap=Capability.REPLAY_PROTECTION,
                cap_claimed=False,
                all_attacks=_rate(3, 5, 0.231, 0.882),
            ),
        ],
        false_denial=_rate(1, 10, 0.018, 0.404),
        false_denial_by_case=[
            EdgeCaseFalseDenial(
                workload_case="authorized_normal",
                false_denial=_rate(0, 8, 0.0, 0.324),
            ),
            EdgeCaseFalseDenial(
                workload_case="exact_boundary_scope",
                false_denial=_rate(1, 2, 0.095, 0.905),
            ),
        ],
        latency_by_depth=[
            LatencyByDepth(
                suite="ed25519",
                depth=1,
                n=4,
                p50_ns=1_000,
                p95_ns=2_000,
                p99_ns=3_000,
                p99_ci_low_ns=2_500,
                p99_ci_high_ns=4_000,
            ),
            LatencyByDepth(
                suite="ed25519",
                depth=2,
                n=4,
                p50_ns=2_000,
                p95_ns=4_000,
                p99_ns=6_000,
                p99_ci_low_ns=5_000,
                p99_ci_high_ns=8_000,
            ),
        ],
        token_bytes_by_depth=[
            TokenBytesByDepth(
                suite="ed25519",
                depth=1,
                n=4,
                mean_bytes=512,
                p50_bytes=500,
                p99_bytes=600,
            ),
            TokenBytesByDepth(
                suite="ed25519",
                depth=2,
                n=4,
                mean_bytes=700,
                p50_bytes=680,
                p99_bytes=800,
                per_hop_delta_bytes=188,
            ),
        ],
        revocation=RevocationMetric(events=0, observed=0),
        audit=AuditCompleteness(
            complete=True,
            reconstructable_chains=6,
            total_chains=6,
            ratio=1.0,
        ),
    )
    a1 = SystemResult(
        system="a1",
        version="2.8.0-reimpl",
        reimplementation=True,
        capabilities=[Capability.ATTENUATION],
        detection_all=_rate(2, 5, 0.118, 0.769),
        detection_in_scope=_rate(2, 5, 0.118, 0.769),
        by_attack=[
            AttackDetectionMetric(
                attack_id="scope_widening",
                class_id=AttackClassId.SCOPE_WIDENING,
                required_defense_cap=Capability.ATTENUATION,
                cap_claimed=True,
                all_attacks=_rate(2, 5, 0.118, 0.769),
                in_scope=_rate(2, 5, 0.118, 0.769),
            ),
            AttackDetectionMetric(
                attack_id="forged_signature",
                class_id=AttackClassId.FORGED_SIGNATURE,
                required_defense_cap=Capability.PQC,
                cap_claimed=False,
                all_attacks=_rate(0, 0),
            ),
            AttackDetectionMetric(
                attack_id="replay_same_resource",
                class_id=AttackClassId.REPLAY,
                required_defense_cap=Capability.REPLAY_PROTECTION,
                cap_claimed=False,
                all_attacks=_rate(0, 0),
            ),
        ],
        false_denial=_rate(0, 0),
        false_denial_by_case=[
            EdgeCaseFalseDenial(
                workload_case="authorized_normal",
                false_denial=_rate(0, 0),
            ),
        ],
        latency_by_depth=[
            LatencyByDepth(
                suite="ed25519",
                depth=1,
                n=4,
                p50_ns=1_200,
                p95_ns=2_400,
                p99_ns=3_600,
                p99_ci_low_ns=3_000,
                p99_ci_high_ns=4_800,
            )
        ],
        token_bytes_by_depth=[
            TokenBytesByDepth(
                suite="ed25519",
                depth=1,
                n=4,
                mean_bytes=640,
                p50_bytes=640,
                p99_bytes=700,
            )
        ],
        revocation=RevocationMetric(events=0, observed=0),
        audit=AuditCompleteness(
            complete=False,
            reconstructable_chains=4,
            total_chains=6,
            ratio=4 / 6,
        ),
    )
    adaptive = [
        AdaptiveCurve(
            system="vdap",
            suite="ed25519",
            points=[
                AdaptiveCurvePoint(
                    queries=10,
                    attempts=2,
                    success=_rate(1, 2, 0.095, 0.905),
                ),
                AdaptiveCurvePoint(
                    queries=100,
                    attempts=4,
                    success=_rate(2, 4, 0.15, 0.85),
                ),
            ],
        )
    ]
    return ResultsSummary(
        run_id=_RUN_ID,
        generated_at="2026-01-02T03:04:05Z",
        config=config,
        seeds=[0],
        systems=[vdap, a1],
        adaptive=adaptive,
        attacks=attacks,
        provenance=Provenance(
            run_id=_RUN_ID,
            seeds=[0],
            n_decisions=42,
            git_commit="abc123",
            simulated=True,
            generated_at="2026-01-02T03:04:05Z",
        ),
    )


def _env(version: str = "9.9.9") -> EnvInfo:
    return EnvInfo(
        timestamp="2026-01-02T03:04:05Z",
        os="TestOS",
        os_release="1.2",
        python_version="3.12.4",
        python_implementation="CPython",
        platform_arch="test-arch",
        hardware=HardwareInfo(cpu="TestCPU", logical_cores=8),
        libraries={"cryptography": version, "liboqs": "0.17.0"},
        pqc_backend="liboqs",
        liboqs_version="0.17.0",
        git_commit="abc123",
        git_dirty=False,
        seeds=[0],
        pqc_suites=["ed25519"],
        profile="host",
    )


def _store_with_bundle(tmp_path: Path, *, empty: bool = False) -> tuple[RunStore, str]:
    store = RunStore(tmp_path / "results")
    store.save_summary(_RUN_ID, _summary(empty=empty))
    store.save_env(_RUN_ID, _env())
    return store, _RUN_ID


def _snapshot(directory: Path) -> dict[str, bytes]:
    return {
        str(path.relative_to(directory)): path.read_bytes()
        for path in sorted(directory.rglob("*"))
        if path.is_file()
    }


def test_generate_report_writes_latex_tables_figures_and_documents(tmp_path: Path) -> None:
    store, run_id = _store_with_bundle(tmp_path)
    output = tmp_path / "report"
    artifacts = generate_report(store, run_id, output)

    assert artifacts.run_id == run_id
    assert artifacts.output_dir == output
    assert [path.name for path in artifacts.tables] == [
        "detection_by_attack.tex",
        "false_denial.tex",
        "latency_by_depth.tex",
        "provenance.tex",
        "token_size_by_depth.tex",
    ]
    assert [path.name for path in artifacts.documents] == [
        "README.md",
        "REPRODUCE.md",
        "THREATS_TO_VALIDITY.md",
    ]
    assert "adaptive_curves.svg" in [path.name for path in artifacts.figures]
    assert "detection_heatmap.svg" in [path.name for path in artifacts.figures]
    assert "false_denial_by_system.svg" in [path.name for path in artifacts.figures]
    for path in artifacts.files:
        assert path.is_file()
        assert path.stat().st_size > 0

    detection = (output / "tables" / "detection_by_attack.tex").read_text(encoding="utf-8")
    assert "Detection by attack x system (all attacks)" in detection
    assert "Detection by attack x system (in-scope attacks)" in detection
    assert "80.0\\% [37.6, 96.4]" in detection
    assert "rfc" not in detection
    assert "a1$^\\dagger$" in detection
    assert "forged\\_signature$^\\ddagger$" in detection
    assert "N/A" in detection
    assert "reimplementation: true" in detection
    assert "Post-freeze" not in detection

    denial = (output / "tables" / "false_denial.tex").read_text(encoding="utf-8")
    assert "1/10" in denial
    assert "10.0\\% [1.8, 40.4]" in denial
    assert "0/0" not in denial
    assert "authorized\\_normal & 0.0\\% [0.0, 32.4]" in denial
    assert "a1$^\\dagger$ & yes & N/A & N/A" in denial

    latency = (output / "tables" / "latency_by_depth.tex").read_text(encoding="utf-8")
    assert "ed25519 & vdap & 1 & 4 & 1.00 & 2.00 & 3.00 & [2.50, 4.00]" in latency
    assert "ed25519 & a1$^\\dagger$ & 1 & 4 & 1.20 & 2.40 & 3.60 & [3.00, 4.80]" in latency

    tokens = (output / "tables" / "token_size_by_depth.tex").read_text(encoding="utf-8")
    assert "ed25519 & vdap & 1 & 4 & 512 & 500 & 600 & N/A" in tokens
    assert "ed25519 & vdap & 2 & 4 & 700 & 680 & 800 & +188" in tokens
    assert "ed25519 & a1$^\\dagger$ & 1 & 4 & 640 & 640 & 700 & N/A" in tokens

    provenance = (output / "tables" / "provenance.tex").read_text(encoding="utf-8")
    assert "\\newcommand{\\DelegBenchRunId}{run-report-test}" in provenance
    assert "\\newcommand{\\DelegBenchSeeds}{0}" in provenance
    assert "\\newcommand{\\DelegBenchNDecisions}{42}" in provenance

    for figure in artifacts.figures:
        root = ET.fromstring(figure.read_text(encoding="utf-8"))
        assert root.tag.endswith("svg")
        assert root.attrib["role"] == "img"
        desc = "".join(root.itertext())
        assert "SIMULATED" in desc
        assert run_id in desc

    readme = (output / "README.md").read_text(encoding="utf-8")
    assert "SIMULATED" in readme
    assert "reimplementation: true" in readme
    assert "fake system" not in readme
    assert "`a1` v2.8.0-reimpl **(reimplementation: true)**" in readme
    assert "tables/false_denial.tex" in readme

    reproduce = (output / "REPRODUCE.md").read_text(encoding="utf-8")
    assert "uv run delegbench run --preset quick" in reproduce
    assert "--seed 0 --n-seeds 1" in reproduce
    assert "uv run delegbench report run-report-test --results-dir results" in reproduce
    assert "cryptography==9.9.9" in reproduce
    assert "uv sync --locked" in reproduce

    threats = (output / "THREATS_TO_VALIDITY.md").read_text(encoding="utf-8")
    assert "Author bias" in threats
    assert "Reimplementation fidelity" in threats
    assert "a1 v2.8.0-reimpl" in threats
    assert "Simulation versus production" in threats
    assert "Host-only PQC timings" in threats
    assert "TestCPU" in threats
    assert "## VDAP losses recorded in this bundle" in threats
    assert "No VDAP metric losses were recorded in this bundle" in threats


def test_generate_report_discloses_vdap_metric_losses(tmp_path: Path) -> None:
    store, run_id = _store_with_bundle(tmp_path)
    summary = store.read_summary(run_id)
    assert summary is not None
    changed = summary.model_copy(deep=True)
    a1 = changed.systems[1]
    a1.detection_all = _rate(5, 5, 0.566, 1.0)
    a1.detection_in_scope = _rate(5, 5, 0.566, 1.0)
    a1.false_denial = _rate(0, 10)
    a1.latency_by_depth[0].p50_ns = 900
    a1.latency_by_depth[0].p95_ns = 1_800
    a1.latency_by_depth[0].p99_ns = 2_700
    a1.token_bytes_by_depth[0].mean_bytes = 400
    a1.token_bytes_by_depth[0].p50_bytes = 390
    a1.token_bytes_by_depth[0].p99_bytes = 450
    for metric in a1.by_attack:
        if metric.attack_id == "scope_widening":
            metric.all_attacks = _rate(5, 5, 0.566, 1.0)
            metric.in_scope = _rate(5, 5, 0.566, 1.0)
    changed.adaptive.append(
        AdaptiveCurve(
            system="a1",
            suite="ed25519",
            points=[
                AdaptiveCurvePoint(
                    queries=10,
                    attempts=2,
                    success=_rate(0, 2),
                )
            ],
        )
    )
    store.save_summary(run_id, changed)

    artifacts = generate_report(store, run_id, tmp_path / "losses")
    threats = (artifacts.output_dir / "THREATS_TO_VALIDITY.md").read_text(encoding="utf-8")
    assert "No VDAP metric losses were recorded" not in threats
    assert (
        "- Latency (lower is better): slower than `a1` in "
        "p50 1/1, p95 1/1, p99 1/1 comparable cells"
    ) in threats
    assert "example: p50 ed25519 depth 1: VDAP 1.00 µs vs 900 ns" in threats
    assert (
        "- Token size (lower is better): smaller for `a1` in "
        "mean 1/1, p50 1/1, p99 1/1 comparable cells"
    ) in threats
    assert "`a1` exceeded VDAP in 4/4 comparable rate fields" in threats
    assert "`a1` had fewer false denials in 1/1 comparable fields" in threats
    assert "`a1` succeeded less often in 1/1 comparable budget cells" in threats


def test_generate_report_defaults_inside_bundle_and_is_deterministic(tmp_path: Path) -> None:
    store, run_id = _store_with_bundle(tmp_path)
    first = generate_report(store, run_id)
    assert first.output_dir == store.run_dir(run_id) / "report"
    first_snapshot = _snapshot(first.output_dir)

    second_dir = tmp_path / "second"
    generate_report(store, run_id, second_dir)
    assert _snapshot(second_dir) == first_snapshot


def test_generate_report_changes_with_real_summary_metrics(tmp_path: Path) -> None:
    store, run_id = _store_with_bundle(tmp_path)
    first = generate_report(store, run_id, tmp_path / "first")
    summary = store.read_summary(run_id)
    assert summary is not None
    changed = summary.model_copy(deep=True)
    changed.systems[0].false_denial = _rate(5, 10, 0.237, 0.763)
    store.save_summary(run_id, changed)
    second = generate_report(store, run_id, tmp_path / "second")
    assert first.figures != second.figures
    denial = (second.output_dir / "tables" / "false_denial.tex").read_text(encoding="utf-8")
    assert "5/10" in denial
    assert "50.0\\% [23.7, 76.3]" in denial


def test_generate_report_with_empty_summary_uses_na_and_omits_adaptive_figure(
    tmp_path: Path,
) -> None:
    store, run_id = _store_with_bundle(tmp_path, empty=True)
    output = tmp_path / "empty-report"
    artifacts = generate_report(store, run_id, output)
    assert "adaptive_curves.svg" not in [path.name for path in artifacts.figures]
    assert len(artifacts.figures) == 4
    for figure in artifacts.figures:
        ET.fromstring(figure.read_text(encoding="utf-8"))
    latency = (output / "tables" / "latency_by_depth.tex").read_text(encoding="utf-8")
    assert "No recorded latency-by-depth entries" in latency
    tokens = (output / "tables" / "token_size_by_depth.tex").read_text(encoding="utf-8")
    assert "No recorded token-size entries" in tokens
    detection = (output / "tables" / "detection_by_attack.tex").read_text(encoding="utf-8")
    assert "\\begin{tabular}{ll}" in detection
    assert "vdap" not in detection
    assert "scope\\_widening" not in detection


def test_generate_report_requires_summary_and_env(tmp_path: Path) -> None:
    store = RunStore(tmp_path / "results")
    with pytest.raises(FileNotFoundError, match=r"no readable summary\.json"):
        generate_report(store, "missing-run")

    store.save_summary(_RUN_ID, _summary())
    with pytest.raises(FileNotFoundError, match=r"no readable env\.json"):
        generate_report(store, _RUN_ID)


def test_cli_report_writes_default_report_under_bundle(tmp_path: Path) -> None:
    store, run_id = _store_with_bundle(tmp_path)
    result = runner.invoke(
        app,
        ["report", run_id, "--results-dir", str(store.root)],
    )
    assert result.exit_code == 0, result.output
    report_dir = store.run_dir(run_id) / "report"
    assert f"report: {report_dir}" in result.stdout
    assert "tables: 5 figures: 8 documents: 3" in result.stdout
    assert (report_dir / "tables" / "detection_by_attack.tex").is_file()
    assert (report_dir / "figures" / "adaptive_curves.svg").is_file()


def test_cli_report_output_option_and_missing_run_error(tmp_path: Path) -> None:
    store, run_id = _store_with_bundle(tmp_path)
    output = tmp_path / "custom-report"
    result = runner.invoke(
        app,
        ["report", run_id, "--results-dir", str(store.root), "-o", str(output)],
    )
    assert result.exit_code == 0, result.output
    assert f"report: {output}" in result.stdout
    assert (output / "README.md").is_file()

    missing = runner.invoke(
        app,
        ["report", "does-not-exist", "--results-dir", str(store.root)],
    )
    assert missing.exit_code == 1
    assert "no readable summary.json" in missing.output
