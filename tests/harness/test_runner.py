"""End-to-end harness tests: bundles, metrics honesty, validation, async and replay."""

from __future__ import annotations

import hashlib
import time
from collections.abc import Mapping
from pathlib import Path

import pytest
from contracts.enums import (
    AttackClassId,
    DecisionValue,
    EventType,
    Outcome,
    RunStatus,
    WorkloadPreset,
)
from contracts.models import AttackToggles, DecisionRecord, Event, RunConfig, map_outcome
from contracts.results import RateEstimate

from delegbench.adversary import LLMProviderNotConfiguredError, build_attack_context
from delegbench.attacks import generate_attack
from delegbench.harness import runner as runner_module
from delegbench.harness.runner import (
    _resolve_attacks,
    audit_completeness_for,
    execute_run,
    replay_attempt,
    run_config_sync,
    start_run,
    validate_run_config,
)
from delegbench.harness.store import RunStore
from delegbench.harness.systems import create_adapter


def _config(
    *,
    system: str = "vdap",
    suite: str = "ed25519",
    mode: str = "none",
    selected: list[str] | None = None,
    include_adaptive: bool = False,
    budgets: list[int] | None = None,
    depth: int = 1,
    fan_out: int = 1,
    seed: int = 0,
    n_seeds: int = 1,
) -> RunConfig:
    return RunConfig(
        systems=[system],
        suites=[suite],
        workload_preset=WorkloadPreset.QUICK,
        depth=depth,
        fan_out=fan_out,
        seed=seed,
        n_seeds=n_seeds,
        attack_toggles=AttackToggles(
            mode=mode,  # type: ignore[arg-type]
            selected=list(selected or []),
            include_adaptive=include_adaptive,
            adaptive_budgets=list(budgets or [2]),
        ),
    )


class _Provider:
    name = "test-provider"

    def __init__(self) -> None:
        self.observations: list[Mapping[str, object]] = []

    def choose_strategy(self, observation: Mapping[str, object]) -> str | None:
        self.observations.append(dict(observation))
        return "suite_downgrade"


def test_validate_run_config_and_attack_resolution() -> None:
    validate_run_config(_config(mode="all"))

    with pytest.raises(ValueError, match="unknown system"):
        validate_run_config(_config(system="nope"))
    with pytest.raises(ValueError, match="unknown suite"):
        validate_run_config(_config(suite="nope"))
    with pytest.raises(ValueError, match="seed must be"):
        validate_run_config(_config(seed=-1))
    with pytest.raises(ValueError, match="seed must be"):
        validate_run_config(_config(seed=2**31))
    with pytest.raises(ValueError, match="seed \\+ n_seeds - 1"):
        validate_run_config(_config(seed=2**31 - 1, n_seeds=2))
    validate_run_config(_config(seed=2**31 - 1, n_seeds=1))

    with pytest.raises(ValueError, match="requires a non-empty selected"):
        validate_run_config(_config(mode="selected", selected=[]))
    with pytest.raises(ValueError, match="unknown attack"):
        validate_run_config(_config(mode="selected", selected=["not-an-attack"]))

    selected = _resolve_attacks(
        _config(
            mode="selected",
            selected=["scope_widening", "scope_widening", "forged_signature", "replay"],
        )
    )
    assert [info.id for info in selected.infos] == [
        "scope_widening",
        "forged_signature",
        "replay_same_resource",
        "replay_cross_resource",
        "replay_after_restart",
    ]
    assert selected.by_id["scope_widening"].class_id is AttackClassId.SCOPE_WIDENING
    assert _resolve_attacks(_config(mode="none")).infos == []


def test_complete_bundle_manifest_metrics_and_audit(tmp_path: Path) -> None:
    store = RunStore(tmp_path)
    config = _config()
    info = store.create_run(config, run_id="run-complete")
    progress: list[float] = []
    summary = execute_run(info.run_id, config, store, progress=progress.append)

    assert progress == sorted(progress)
    assert progress[-1] == pytest.approx(1.0)
    final = store.get_run(info.run_id)
    assert final is not None
    assert final.status is RunStatus.COMPLETED
    assert final.progress == pytest.approx(1.0)
    assert final.started_at is not None and final.finished_at is not None
    assert final.error is None
    assert final.config == config
    assert store.get_run("run-complete") == final

    directory = store.run_dir(info.run_id)
    for name in (
        "summary.json",
        "env.json",
        "events.ndjson",
        "decisions.ndjson",
        "run.json",
        "bundle.json",
    ):
        assert (directory / name).exists(), name

    manifest = store.read_manifest(info.run_id)
    assert manifest is not None
    assert [item.path for item in manifest.files] == [
        "summary.json",
        "env.json",
        "events.ndjson",
        "decisions.ndjson",
        "run.json",
    ]
    for item in manifest.files:
        raw = (directory / item.path).read_bytes()
        assert item.size_bytes == len(raw)
        assert item.sha256 == hashlib.sha256(raw).hexdigest()

    summary_disk = store.read_summary(info.run_id)
    assert summary_disk == summary
    env = store.read_env(info.run_id)
    assert env is not None
    assert env.seeds == [0]
    assert env.pqc_suites == ["ed25519"]
    assert env.libraries["delegbench"]
    assert env.simulated is True

    event_lines = (directory / "events.ndjson").read_text(encoding="utf-8").splitlines()
    events = [Event.model_validate_json(line) for line in event_lines]
    stored_events = store.read_events(info.run_id)
    assert len(stored_events) == len(events)
    assert [event.seq for event in events] == list(range(len(events)))
    assert events[0].type is EventType.RUN_STARTED
    assert events[-1].type is EventType.RUN_FINISHED
    assert all(event.run_id == info.run_id for event in events)

    decision_lines = (directory / "decisions.ndjson").read_text(encoding="utf-8").splitlines()
    decisions = [DecisionRecord.model_validate_json(line) for line in decision_lines]
    assert len(decisions) == summary.provenance.n_decisions
    assert decisions
    assert all(record.run_id == info.run_id and record.seed == 0 for record in decisions)
    assert summary.seeds == [0]
    assert summary.provenance.simulated is True
    assert summary.provenance.n_decisions == len(decisions)
    assert summary.provenance.git_commit == final.git_commit

    assert len(summary.systems) == 1
    system = summary.systems[0]
    assert system.system == "vdap"
    assert system.reimplementation is False
    assert system.detection_all.trials == 0
    assert system.detection_all.rate is None
    assert system.detection_all.ci_method == "none"
    assert system.detection_in_scope is not None
    assert system.detection_in_scope.rate is None
    assert system.false_denial.successes == 0
    assert system.false_denial.trials > 0
    assert system.false_denial.rate == pytest.approx(
        system.false_denial.successes / system.false_denial.trials
    )
    assert system.revocation.events == 0
    assert system.revocation.observed == 0
    assert system.revocation.propagation_p50_s is None
    assert system.revocation.propagation_p99_s is None
    assert sum(group.n for group in system.latency_by_depth) == len(decisions)
    assert sum(group.n for group in system.token_bytes_by_depth) == len(decisions)
    assert all(group.p50_ns <= group.p95_ns <= group.p99_ns for group in system.latency_by_depth)
    assert system.audit.total_chains == len(decisions)
    assert system.audit.reconstructable_chains == len(decisions)
    assert system.audit.complete is True
    assert system.audit.ratio == pytest.approx(1.0)

    # Removing a real token event must reduce measured audit completeness.
    broken_events = [dict(event) for event in stored_events]
    token_index = next(
        index
        for index, event in enumerate(broken_events)
        if event.get("type") == EventType.TOKEN_ISSUED.value
    )
    del broken_events[token_index]
    broken = audit_completeness_for("vdap", decisions, broken_events)
    assert broken.complete is False
    assert broken.reconstructable_chains < broken.total_chains
    assert broken.total_chains == len(decisions)
    no_events = audit_completeness_for("vdap", decisions, [])
    assert no_events.complete is False
    assert no_events.reconstructable_chains == 0
    assert no_events.ratio == 0.0


def test_attack_metrics_report_all_attacks_and_na_in_scope(tmp_path: Path) -> None:
    store = RunStore(tmp_path)
    config = _config(
        system="rfc8693",
        mode="selected",
        selected=["scope_widening", "forged_signature"],
    )
    final, summary = run_config_sync(config, store=store)
    assert final.status is RunStatus.COMPLETED
    system = summary.systems[0]
    assert system.system == "rfc8693"
    metrics = {metric.attack_id: metric for metric in system.by_attack}
    assert list(metrics) == ["scope_widening", "forged_signature"]

    claimed = metrics["scope_widening"]
    assert claimed.cap_claimed is True
    assert claimed.all_attacks.trials > 0
    assert claimed.in_scope is not None
    assert claimed.in_scope == claimed.all_attacks

    unclaimed = metrics["forged_signature"]
    assert unclaimed.cap_claimed is False
    assert unclaimed.all_attacks.trials > 0
    assert unclaimed.all_attacks.rate is not None
    assert unclaimed.in_scope is not None
    assert unclaimed.in_scope.rate is None
    assert unclaimed.in_scope.trials == 0
    assert unclaimed.in_scope.successes == 0
    assert unclaimed.in_scope.ci_method == "none"

    assert system.detection_all.trials == sum(
        metric.all_attacks.trials for metric in system.by_attack
    )
    assert system.detection_in_scope is not None
    assert system.detection_in_scope.trials == sum(
        metric.in_scope.trials
        for metric in system.by_attack
        if metric.in_scope is not None and metric.cap_claimed
    )
    assert system.detection_all.successes == sum(
        metric.all_attacks.successes for metric in system.by_attack
    )
    assert system.audit.total_chains == summary.provenance.n_decisions
    assert system.audit.complete is (
        system.audit.reconstructable_chains == system.audit.total_chains
    )

    decisions, total = store.get_decisions(final.run_id, limit=10000)
    assert total == len(decisions) == summary.provenance.n_decisions
    attack_decisions = [record for record in decisions if record.attack_id is not None]
    assert {record.attack_id for record in attack_decisions} == {
        "scope_widening",
        "forged_signature",
    }
    assert summary.attacks
    assert [attack.id for attack in summary.attacks] == [
        "scope_widening",
        "forged_signature",
    ]


def test_adaptive_curve_default_offline_and_llm_provider_wiring(tmp_path: Path) -> None:
    config = _config(include_adaptive=True, budgets=[2])
    offline_store = RunStore(tmp_path / "offline")
    _, offline = run_config_sync(config, store=offline_store)
    assert len(offline.adaptive) == 1
    curve = offline.adaptive[0]
    assert curve.system == "vdap"
    assert curve.suite == "ed25519"
    assert len(curve.points) == 1
    point = curve.points[0]
    assert point.queries == 2
    assert point.attempts == 2
    assert point.success.trials == 2
    assert sum(item.attempts for item in point.strategy_breakdown) == 2

    provider = _Provider()
    llm_store = RunStore(tmp_path / "llm")
    _, llm_summary = run_config_sync(
        config,
        store=llm_store,
        llm_attacker=True,
        llm_provider=provider,
    )
    assert len(provider.observations) == 2
    assert [item.strategy for item in llm_summary.adaptive[0].points[0].strategy_breakdown] == [
        "suite_downgrade"
    ]
    assert llm_summary.adaptive[0].points[0].strategy_breakdown[0].attempts == 2
    assert llm_summary.adaptive[0].points[0].attempts == 2


def test_llm_attacker_validation_fails_before_creating_run(tmp_path: Path) -> None:
    store = RunStore(tmp_path / "validate")
    non_adaptive = _config(include_adaptive=False)
    adaptive = _config(include_adaptive=True, budgets=[2])

    with pytest.raises(LLMProviderNotConfiguredError):
        run_config_sync(adaptive, store=store, llm_attacker=True)
    with pytest.raises(ValueError, match="include_adaptive"):
        run_config_sync(
            non_adaptive,
            store=store,
            llm_attacker=True,
            llm_provider=_Provider(),
        )
    with pytest.raises(ValueError, match="disabled"):
        run_config_sync(
            adaptive,
            store=store,
            llm_attacker=False,
            llm_provider=_Provider(),
        )
    with pytest.raises(ValueError, match="llm_provider must define"):
        run_config_sync(
            adaptive,
            store=store,
            llm_attacker=True,
            llm_provider=object(),  # type: ignore[arg-type]
        )
    with pytest.raises(LLMProviderNotConfiguredError):
        start_run(adaptive, store=store, llm_attacker=True)
    assert store.list_runs()[1] == 0


def test_start_run_executes_in_background_thread(tmp_path: Path) -> None:
    store = RunStore(tmp_path / "async")
    config = _config()
    info = start_run(config, store=store, run_id="run-async")
    assert info.run_id == "run-async"
    assert info.status is RunStatus.QUEUED

    deadline = time.monotonic() + 10.0
    final = store.get_run("run-async")
    while time.monotonic() < deadline and (
        final is None or final.status not in {RunStatus.COMPLETED, RunStatus.FAILED}
    ):
        time.sleep(0.01)
        final = store.get_run("run-async")
    assert final is not None
    assert final.status is RunStatus.COMPLETED, final.error
    assert store.read_summary("run-async") is not None
    assert store.read_manifest("run-async") is not None


def test_execute_run_marks_failed_on_exception(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    store = RunStore(tmp_path / "failed")
    config = _config()
    info = store.create_run(config, run_id="run-failed")

    def boom(name: str) -> object:
        raise RuntimeError("boom")

    monkeypatch.setattr(runner_module, "create_adapter", boom)
    with pytest.raises(RuntimeError, match="boom"):
        execute_run(info.run_id, config, store)
    failed = store.get_run(info.run_id)
    assert failed is not None
    assert failed.status is RunStatus.FAILED
    assert failed.error is not None and "RuntimeError: boom" in failed.error
    assert failed.finished_at is not None
    assert store.read_summary(info.run_id) is None
    assert store.read_manifest(info.run_id) is None
    assert store.events_path(info.run_id).exists()


def test_revocation_metric_uses_real_events(tmp_path: Path) -> None:
    store = RunStore(tmp_path / "revocation")
    config = _config(depth=2, fan_out=2)
    final, summary = run_config_sync(config, store=store)
    assert final.status is RunStatus.COMPLETED
    system = summary.systems[0]
    revocation = system.revocation
    revoked_events = [
        event for event in store.read_events(final.run_id) if event.get("type") == "revoked"
    ]
    assert revocation.events > 0
    assert len(revoked_events) == revocation.events
    assert revocation.observed <= revocation.events
    if revocation.observed > 0:
        # Workload revocations are applied synchronously before invocation.
        assert revocation.propagation_p50_s == 0.0
        assert revocation.propagation_p99_s == 0.0
    else:
        assert revocation.propagation_p50_s is None
        assert revocation.propagation_p99_s is None
    assert system.audit.total_chains == summary.provenance.n_decisions
    assert system.audit.complete is True


def test_replay_attempt_matches_oracle_and_rejects_unknown_system() -> None:
    adapter = create_adapter("vdap")
    context = build_attack_context(adapter, "ed25519", 0)
    attempt = generate_attack("scope_widening", context)[0]
    response = replay_attempt("vdap", "ed25519", attempt)
    assert response.latency_ns >= 0
    decision_value = DecisionValue.ALLOW if response.decision.allow else DecisionValue.DENY
    assert response.outcome == map_outcome(response.oracle_label, decision_value)
    assert isinstance(response.outcome, Outcome)

    with pytest.raises(ValueError, match="unknown system"):
        replay_attempt("not-a-system", "ed25519", attempt)


def test_rate_estimate_wilson_is_used_for_detection_in_scope() -> None:
    # Guard against regressions to point estimates without CIs in summary metrics.
    from delegbench.harness.stats import rate_estimate

    estimate = rate_estimate(1, 4)
    assert estimate.ci_low is not None and estimate.ci_high is not None
    assert estimate.ci_low < estimate.rate < estimate.ci_high  # type: ignore[operator]
    assert estimate.ci_method == "wilson"
    assert isinstance(estimate, RateEstimate)
