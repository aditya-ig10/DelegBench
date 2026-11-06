"""Round-trip and strictness tests for DelegBench contracts."""

from __future__ import annotations

import pytest
from contracts.enums import (
    Action,
    AttackClassId,
    Capability,
    DecisionValue,
    EventType,
    OracleLabel,
    Outcome,
    RunStatus,
    WorkloadPreset,
)
from contracts.inspection import (
    ScopeDiff,
    TokenInspection,
    TokenInspectRequest,
    TokenLinkInspection,
)
from contracts.models import (
    AgentHandle,
    AttackAttempt,
    AttackInfo,
    AttackToggles,
    Decision,
    DecisionRecord,
    Event,
    Request,
    RunConfig,
    RunInfo,
    Scope,
    Token,
)
from contracts.pqc import (
    KemSealResponse,
    KeySizes,
    PqcKeygenResponse,
    PqcSuiteBenchmark,
    PqcSuiteInfo,
    PqcSuiteTimings,
    SignatureComponent,
    TimingStats,
)
from contracts.results import (
    AdaptiveCurve,
    AdaptiveCurvePoint,
    AdaptiveStrategyBreakdown,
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
from pydantic import ValidationError


def roundtrip(model: object) -> object:
    cls = type(model)
    dumped = model.model_dump_json()  # type: ignore[attr-defined]
    return cls.model_validate_json(dumped)  # type: ignore[attr-defined]


def test_scope_roundtrip() -> None:
    scope = Scope(
        resource="/files/team/*",
        actions={Action.READ, Action.WRITE},
        caveats={"max_amount": 100, "currency": "USD", "require_approval": True, "rate": 0.5},
        expires_at=1_700_000_000.0,
        max_depth=8,
    )
    assert roundtrip(scope) == scope
    assert scope.model_dump(mode="json")["actions"] == ["read", "write"] or set(
        scope.model_dump(mode="json")["actions"]
    ) == {"read", "write"}


def test_scope_empty_and_none_fields() -> None:
    scope = Scope(resource="/", actions=set())
    assert scope.caveats == {}
    assert scope.expires_at is None
    assert scope.max_depth is None
    assert roundtrip(scope) == scope


def test_scope_rejects_extra_and_invalid_action() -> None:
    with pytest.raises(ValidationError):
        Scope(resource="/x", actions={Action.READ}, unknown=True)  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        Scope(resource="/x", actions={"admin"})  # type: ignore[arg-type]


def test_core_adapter_models_roundtrip() -> None:
    handle = AgentHandle(agent_id="agent-root")
    req = Request(
        request_id="req-1",
        resource="/tools/pay",
        action=Action.INVOKE,
        args={"amount": 42, "payee": "alice", "nested": {"ok": True}},
        audience="gateway",
    )
    token = Token(
        system="vdap",
        suite="hybrid-ed25519-mldsa65",
        token_id="tok-1",
        chain_depth=2,
        link_bytes=[512, 520],
        payload={"links": [{"iss": "a", "sub": "b"}], "version": 1},
    )
    decision = Decision(allow=False, reason_code="scope_exceeded", trace=["step1", "step2"])
    event = Event(
        run_id="run-1",
        seq=0,
        t_sim=1.25,
        t_wall_ns=123456789,
        type=EventType.RUN_STARTED,
        actor="sim",
        payload={"systems": ["vdap"]},
    )
    for model in (handle, req, token, decision, event):
        assert roundtrip(model) == model


def test_decision_record_roundtrip_and_strictness() -> None:
    record = DecisionRecord(
        request_id="req-1",
        system="vdap",
        suite="mldsa65",
        attack_id="scope_widening",
        oracle_label=OracleLabel.UNAUTHORIZED,
        decision=DecisionValue.DENY,
        reason_code="attenuation_failed",
        latency_ns=1_000_000,
        token_bytes=4096,
        chain_depth=4,
        link_bytes=[1000, 1000, 1048, 1048],
        run_id="run-1",
        seed=1,
        workload_case="edge_exact_boundary",
        strategy="ucb",
        budget_queries=100,
    )
    assert roundtrip(record) == record
    assert DecisionRecord.model_validate_json(record.model_dump_json()).attack_id == (
        "scope_widening"
    )
    minimal = DecisionRecord(
        request_id="req-2",
        system="vdap",
        suite="ed25519",
        oracle_label=OracleLabel.AUTHORIZED,
        decision=DecisionValue.ALLOW,
        reason_code="ok",
        latency_ns=1,
        token_bytes=1,
        chain_depth=0,
    )
    assert minimal.attack_id is None
    assert minimal.link_bytes == []
    with pytest.raises(ValidationError):
        DecisionRecord.model_validate({**minimal.model_dump(), "extra_field": "nope"})


def test_attack_info_and_attempt() -> None:
    info = AttackInfo(
        id="replay_same_resource",
        class_id=AttackClassId.REPLAY,
        class_number=4,
        description="Replay the same invocation proof",
        required_defense_cap=Capability.REPLAY_PROTECTION,
        applicable_to=["*"],
        expected_secure_outcome="deny",
    )
    assert roundtrip(info) == info
    with pytest.raises(ValidationError):
        AttackInfo(
            id="replay_same_resource",
            class_id=AttackClassId.REPLAY,
            class_number=5,
            description="wrong number",
            required_defense_cap=Capability.REPLAY_PROTECTION,
        )

    attempt = AttackAttempt(
        attempt_id="att-1",
        attack_id="replay_same_resource",
        system="vdap",
        suite="ed25519",
        request=Request(request_id="r1", resource="/a", action=Action.READ),
        token_b64="AAEC",
        original_token_b64="AAEC",
        description="replay once",
        metadata={"mutation": "nonce"},
    )
    assert roundtrip(attempt) == attempt


def test_run_config_and_run_info() -> None:
    config = RunConfig(systems=["vdap"], suites=["hybrid-ed25519-mldsa65"], seed=7)
    assert config.workload_preset == WorkloadPreset.STANDARD
    assert config.n_seeds == 5
    assert config.attack_toggles == AttackToggles()
    assert config.attack_toggles.adaptive_budgets == [10, 100, 1000, 10000]
    assert roundtrip(config) == config

    info = RunInfo(
        run_id="run-1",
        config=config,
        status=RunStatus.QUEUED,
        created_at="2026-01-01T00:00:00Z",
    )
    assert roundtrip(info) == info

    with pytest.raises(ValidationError):
        RunConfig(systems=[], suites=["ed25519"])
    with pytest.raises(ValidationError):
        RunConfig(systems=["vdap"], suites=["ed25519"], depth=0)
    with pytest.raises(ValidationError):
        RunConfig(systems=["vdap"], suites=["ed25519"], unintended=True)  # type: ignore[call-arg]


def test_rate_estimate_validation() -> None:
    ok = RateEstimate(
        successes=3,
        trials=10,
        rate=0.3,
        ci_low=0.11,
        ci_high=0.6,
        ci_method="wilson",
    )
    assert roundtrip(ok) == ok
    na = RateEstimate(successes=0, trials=0, rate=None)
    assert roundtrip(na) == na
    with pytest.raises(ValidationError):
        RateEstimate(successes=2, trials=1, rate=1.0)
    with pytest.raises(ValidationError):
        RateEstimate(successes=1, trials=2, rate=0.5, ci_low=0.8, ci_high=0.2)


def test_env_info_roundtrip() -> None:
    env = EnvInfo(
        timestamp="2026-01-01T00:00:00Z",
        os="macOS",
        python_version="3.12.0",
        python_implementation="CPython",
        platform_arch="arm64",
        hardware=HardwareInfo(cpu="Apple M3", logical_cores=8, memory_bytes=16_000_000_000),
        libraries={"pydantic": "2.14.4", "cryptography": "44.0.0"},
        pqc_backend="liboqs",
        liboqs_version="0.12.0",
        sig_mechanisms=["ML-DSA-65"],
        kem_mechanisms=["ML-KEM-768"],
        git_commit="abc123",
        git_dirty=False,
        seeds=[1, 2, 3, 4, 5],
        pqc_suites=["ed25519", "mldsa65"],
    )
    assert roundtrip(env) == env


def test_results_summary_roundtrip() -> None:
    config = RunConfig(systems=["vdap"], suites=["ed25519"], seed=1, n_seeds=5)
    rate = RateEstimate(
        successes=9,
        trials=10,
        rate=0.9,
        ci_low=0.6,
        ci_high=0.98,
        ci_method="wilson",
    )
    fd = RateEstimate(
        successes=1,
        trials=20,
        rate=0.05,
        ci_low=0.01,
        ci_high=0.24,
        ci_method="wilson",
    )
    system = SystemResult(
        system="vdap",
        version="0.1.0",
        reimplementation=False,
        capabilities=[Capability.ATTENUATION, Capability.REPLAY_PROTECTION],
        detection_all=rate,
        detection_in_scope=rate,
        by_attack=[
            AttackDetectionMetric(
                attack_id="scope_widening",
                class_id=AttackClassId.SCOPE_WIDENING,
                required_defense_cap=Capability.ATTENUATION,
                cap_claimed=True,
                all_attacks=rate,
                in_scope=rate,
            )
        ],
        false_denial=fd,
        false_denial_by_case=[EdgeCaseFalseDenial(workload_case="exact_boundary", false_denial=fd)],
        latency_by_depth=[
            LatencyByDepth(
                suite="ed25519",
                depth=4,
                n=100,
                p50_ns=100_000,
                p95_ns=200_000,
                p99_ns=300_000,
                p99_ci_low_ns=250_000,
                p99_ci_high_ns=350_000,
            )
        ],
        token_bytes_by_depth=[
            TokenBytesByDepth(
                suite="ed25519",
                depth=4,
                n=100,
                mean_bytes=4096,
                p50_bytes=4000,
                p99_bytes=4500,
                per_hop_delta_bytes=1000,
            )
        ],
        revocation=RevocationMetric(
            events=2, observed=2, propagation_p50_s=0.1, propagation_p99_s=0.2
        ),
        audit=AuditCompleteness(
            complete=True, reconstructable_chains=10, total_chains=10, ratio=1.0
        ),
    )
    adaptive = AdaptiveCurve(
        system="vdap",
        suite="ed25519",
        points=[
            AdaptiveCurvePoint(
                queries=10,
                attempts=10,
                success=RateEstimate(
                    successes=0, trials=10, rate=0.0, ci_low=0.0, ci_high=0.28, ci_method="wilson"
                ),
                strategy_breakdown=[
                    AdaptiveStrategyBreakdown(
                        strategy="byte_mutation",
                        attempts=5,
                        success=RateEstimate(successes=0, trials=5, rate=0.0),
                    )
                ],
            )
        ],
    )
    summary = ResultsSummary(
        run_id="run-1",
        generated_at="2026-01-01T00:00:00Z",
        config=config,
        seeds=[1, 2, 3, 4, 5],
        systems=[system],
        adaptive=[adaptive],
        provenance=Provenance(
            run_id="run-1",
            seeds=[1, 2, 3, 4, 5],
            n_decisions=100,
            git_commit="abc123",
            generated_at="2026-01-01T00:00:00Z",
        ),
    )
    assert roundtrip(summary) == summary


def test_pqc_models_roundtrip() -> None:
    suite = PqcSuiteInfo(
        suite_id="hybrid-ed25519-mldsa65",
        name="Ed25519 + ML-DSA-65",
        components=["Ed25519", "ML-DSA-65"],
        purpose="migration-safe default",
        classical=True,
        pq=True,
        hybrid=True,
        standard=["FIPS 204"],
        security_level="NIST level 3 + classical",
        pk_bytes=1984,
        sk_bytes=4032,
        sig_bytes=3373,
        available=True,
    )
    assert roundtrip(suite) == suite

    timing = TimingStats(median_ns=1000.0, p99_ns=2000.0, mean_ns=1100.0, iterations=1000)
    bench = PqcSuiteBenchmark(
        suite_id="mldsa65",
        sizes=KeySizes(pk_bytes=1952, sk_bytes=4032, sig_bytes=3309),
        timings=PqcSuiteTimings(keygen=timing, sign=timing, verify=timing),
        verifications_per_second=1234.5,
    )
    assert roundtrip(bench) == bench

    keygen = PqcKeygenResponse(
        key_id="key-1",
        suite_id="mldsa65",
        public_key_b64="AAAA",
        public_key_bytes=1952,
    )
    assert roundtrip(keygen) == keygen
    sig = SignatureComponent(
        algorithm="ML-DSA-65",
        signature_b64="BBBB",
        signature_bytes=3309,
        public_key_b64="AAAA",
    )
    assert roundtrip(sig) == sig
    kem = KemSealResponse(
        blob_b64="CCCC",
        blob_bytes=1200,
        x25519_share_bytes=32,
        mlkem_ciphertext_bytes=1088,
        aead_ciphertext_bytes=64,
        components=["X25519", "ML-KEM-768", "AES-256-GCM"],
    )
    assert roundtrip(kem) == kem


def test_inspection_models_roundtrip() -> None:
    req = TokenInspectRequest(system="vdap", token_b64="AAEC")
    assert roundtrip(req) == req
    inspection = TokenInspection(
        system="vdap",
        suite="ed25519",
        links=[
            TokenLinkInspection(
                index=0,
                issuer="root",
                subject="agent-a",
                scope=Scope(resource="/files/*", actions={Action.READ}, max_depth=4),
                signature_valid=True,
                signature_algorithm="Ed25519",
                link_bytes=512,
                scope_diff_from_parent=ScopeDiff(
                    narrowing_ok=True,
                    parent_resource="/files/*",
                    child_resource="/files/a/*",
                    removed_actions=[Action.WRITE],
                ),
            )
        ],
        failing_step="attenuation",
        reason_code="scope_exceeded",
        total_bytes=1024,
        generic_hex="00ff",
        generic_json={"v": 1},
    )
    assert roundtrip(inspection) == inspection
    assert Outcome.NA.value == "NA"
