"""Contract-level tests for the DelegBench FastAPI surface."""

from __future__ import annotations

import base64
import json
import time
from pathlib import Path

import pytest
from contracts.api import (
    AttackListResponse,
    AttackReplayResponse,
    DecisionPage,
    HealthResponse,
    ProtocolListResponse,
    RunListResponse,
)
from contracts.enums import CONTRACT_VERSION, Action, DecisionValue, EventType, RunStatus
from contracts.inspection import TokenInspection
from contracts.models import AttackAttempt, Event, RunConfig, RunInfo, map_outcome
from contracts.pqc import (
    KemSealResponse,
    PqcBenchmarkResult,
    PqcKeygenResponse,
    PqcSignResponse,
    PqcSuitesResponse,
)
from contracts.results import EnvInfo, ResultsSummary
from fastapi.testclient import TestClient

from delegbench.adversary import build_attack_context
from delegbench.api import app
from delegbench.attacks import ATTACK_INFOS, generate_attack
from delegbench.attacks.post_freeze import POST_FREEZE_INFOS
from delegbench.attacks.registry import class_ids as attack_class_ids
from delegbench.harness.store import RunStore, results_root
from delegbench.harness.systems import create_adapter, protocol_infos
from delegbench.pqc.domain import build_signed_message, normalize_domain_tag
from delegbench.pqc.registry import SUITE_IDS, get_suite

REPO_ROOT = Path(__file__).resolve().parents[2]


def _run_config_payload(*, system: str = "vdap") -> dict[str, object]:
    return {
        "systems": [system],
        "suites": ["ed25519"],
        "workload_preset": "quick",
        "depth": 1,
        "fan_out": 1,
        "seed": 0,
        "n_seeds": 1,
        "narrowing_strategy": "uniform",
        "attack_toggles": {
            "mode": "selected",
            "selected": ["scope_widening"],
            "include_adaptive": False,
            "adaptive_budgets": [2],
            "include_post_freeze": False,
        },
    }


def _wait_for_terminal(client: TestClient, run_id: str, timeout: float = 10.0) -> RunInfo:
    deadline = time.monotonic() + timeout
    last: RunInfo | None = None
    while time.monotonic() < deadline:
        response = client.get(f"/runs/{run_id}")
        assert response.status_code == 200
        last = RunInfo.model_validate(response.json())
        if last.status in {RunStatus.COMPLETED, RunStatus.FAILED, RunStatus.CANCELLED}:
            return last
        time.sleep(0.02)
    pytest.fail(f"run {run_id} did not finish: {last}")


def _completed_run(client: TestClient) -> RunInfo:
    created = client.post("/runs", json=_run_config_payload())
    assert created.status_code == 202, created.text
    info = RunInfo.model_validate(created.json())
    assert info.status is RunStatus.QUEUED
    final = _wait_for_terminal(client, info.run_id)
    assert final.status is RunStatus.COMPLETED, final.error
    return final


def _make_attempt() -> AttackAttempt:
    adapter = create_adapter("vdap")
    context = build_attack_context(adapter, "ed25519", 0)
    return generate_attack("scope_widening", context)[0]


def _make_ed25519_token() -> bytes:
    from contracts.models import Scope

    adapter = create_adapter("vdap")
    adapter.setup("ed25519", 0)
    handle = adapter.register_agent("root-agent")
    token = adapter.issue_root(
        handle,
        Scope(
            resource="org/**",
            actions={Action.READ, Action.WRITE},
            caveats={"region": "us"},
        ),
    )
    return adapter.serialize(token)


def test_health_protocols_attacks_env_and_openapi_contract(client: TestClient) -> None:
    health = client.get("/health")
    assert health.status_code == 200
    assert HealthResponse.model_validate(health.json()).version == CONTRACT_VERSION

    protocols_raw = client.get("/protocols")
    assert protocols_raw.status_code == 200
    protocols = ProtocolListResponse.model_validate(protocols_raw.json())
    assert protocols.protocols == protocol_infos()

    attacks_raw = client.get("/attacks")
    assert attacks_raw.status_code == 200
    attacks = AttackListResponse.model_validate(attacks_raw.json())
    assert attacks.attacks == [*ATTACK_INFOS, *POST_FREEZE_INFOS]
    assert attacks.class_ids == attack_class_ids()

    env_raw = client.get("/env")
    assert env_raw.status_code == 200
    env = EnvInfo.model_validate(env_raw.json())
    assert env.simulated is True
    assert env.seeds == []
    assert env.pqc_suites == list(SUITE_IDS)
    assert "cryptography" in env.libraries

    committed = json.loads((REPO_ROOT / "contracts" / "openapi.json").read_text(encoding="utf-8"))
    assert app.openapi() == committed
    served = client.get("/openapi.json")
    assert served.status_code == 200
    assert served.json() == committed


def test_run_lifecycle_bundle_and_query_endpoints(client: TestClient, results_dir: Path) -> None:
    empty = client.get("/runs")
    assert empty.status_code == 200
    assert RunListResponse.model_validate(empty.json()).total == 0

    invalid_config = _run_config_payload()
    invalid_config["systems"] = ["not-a-system"]
    invalid = client.post("/runs", json=invalid_config)
    assert invalid.status_code == 422
    assert client.get("/runs").json()["total"] == 0

    final = _completed_run(client)
    run_id = final.run_id
    assert final.progress == pytest.approx(1.0)
    assert final.started_at is not None and final.finished_at is not None
    assert client.get(f"/runs/{run_id}").json() == final.model_dump(mode="json")

    listed = client.get("/runs", params={"limit": 1, "offset": 0})
    assert listed.status_code == 200
    page = RunListResponse.model_validate(listed.json())
    assert page.total == 1
    assert [run.run_id for run in page.runs] == [run_id]
    second = client.get("/runs", params={"limit": 1, "offset": 1})
    assert second.status_code == 200
    assert RunListResponse.model_validate(second.json()).runs == []
    assert client.get("/runs", params={"limit": 0}).status_code == 422
    assert client.get("/runs", params={"offset": -1}).status_code == 422

    summary_raw = client.get(f"/runs/{run_id}/summary")
    assert summary_raw.status_code == 200
    summary = ResultsSummary.model_validate(summary_raw.json())
    assert summary.run_id == run_id
    assert summary.config == RunConfig.model_validate(_run_config_payload())
    assert summary.provenance.n_decisions > 0
    assert summary.provenance.simulated is True
    assert run_id in summary_raw.text

    store = RunStore(results_dir)
    assert store.read_summary(run_id) == summary
    assert store.read_env(run_id) is not None
    assert store.read_manifest(run_id) is not None

    decisions_raw = client.get(f"/runs/{run_id}/decisions", params={"limit": 1000})
    assert decisions_raw.status_code == 200
    decisions = DecisionPage.model_validate(decisions_raw.json())
    assert decisions.total == len(decisions.items) == summary.provenance.n_decisions
    assert decisions.offset == 0 and decisions.limit == 1000
    assert all(item.run_id == run_id for item in decisions.items)

    sliced = client.get(f"/runs/{run_id}/decisions", params={"offset": 1, "limit": 2})
    assert sliced.status_code == 200
    sliced_page = DecisionPage.model_validate(sliced.json())
    assert sliced_page.total == decisions.total
    assert sliced_page.offset == 1 and sliced_page.limit == 2
    assert sliced_page.items == decisions.items[1:3]
    beyond = client.get(
        f"/runs/{run_id}/decisions",
        params={"offset": decisions.total + 10, "limit": 2},
    )
    assert beyond.status_code == 200
    assert DecisionPage.model_validate(beyond.json()).items == []
    assert client.get(f"/runs/{run_id}/decisions", params={"limit": 0}).status_code == 422

    filtered_system = client.get(
        f"/runs/{run_id}/decisions", params={"system": "vdap", "limit": 1000}
    )
    assert filtered_system.status_code == 200
    assert DecisionPage.model_validate(filtered_system.json()).total == decisions.total
    other_system = client.get(f"/runs/{run_id}/decisions", params={"system": "macaroon"})
    assert DecisionPage.model_validate(other_system.json()).total == 0

    attack_page_raw = client.get(
        f"/runs/{run_id}/decisions",
        params={"attack_id": "scope_widening", "limit": 1000},
    )
    assert attack_page_raw.status_code == 200
    attack_page = DecisionPage.model_validate(attack_page_raw.json())
    assert attack_page.total > 0
    assert all(item.attack_id == "scope_widening" for item in attack_page.items)
    assert (
        DecisionPage.model_validate(
            client.get(f"/runs/{run_id}/decisions", params={"attack_id": "missing"}).json()
        ).total
        == 0
    )

    for path in ("", "/summary", "/events", "/decisions"):
        missing = client.get(f"/runs/does-not-exist{path}")
        assert missing.status_code == 404, path


def test_sse_event_stream_replays_drains_and_validates_params(client: TestClient) -> None:
    final = _completed_run(client)
    run_id = final.run_id
    # The fixture set DELEGBENCH_RESULTS_DIR, so the store resolves the same root.
    stored = RunStore(results_root()).read_events(run_id)
    assert stored

    with client.stream("GET", f"/runs/{run_id}/events", params={"speed": 16.0}) as response:
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/event-stream")
        frames = [
            line[len("data: ") :] for line in response.iter_lines() if line.startswith("data: ")
        ]
    assert len(frames) == len(stored)
    events = [Event.model_validate_json(frame) for frame in frames]
    assert [event.seq for event in events] == list(range(len(events)))
    assert events[0].type is EventType.RUN_STARTED
    assert events[-1].type is EventType.RUN_FINISHED
    assert all(event.run_id == run_id for event in events)

    start = max(0, len(stored) // 2)
    with client.stream(
        "GET",
        f"/runs/{run_id}/events",
        params={"from_seq": start, "speed": 16.0},
    ) as response:
        assert response.status_code == 200
        partial = [
            Event.model_validate_json(line[len("data: ") :])
            for line in response.iter_lines()
            if line.startswith("data: ")
        ]
    assert [event.seq for event in partial] == list(range(start, len(stored)))

    with client.stream(
        "GET",
        f"/runs/{run_id}/events",
        params={"replay": "false", "speed": 16.0},
    ) as response:
        assert response.status_code == 200
        body = "".join(response.iter_lines())
    assert "data:" not in body

    assert client.get(f"/runs/{run_id}/events", params={"speed": 0.1}).status_code == 422
    assert client.get("/runs/missing/events").status_code == 404


def test_attack_replay_and_token_inspection_endpoints(client: TestClient) -> None:
    attempt = _make_attempt()
    replay_body = {
        "system": "vdap",
        "suite": "ed25519",
        "attempt": attempt.model_dump(mode="json"),
    }
    replayed = client.post("/attacks/replay", json=replay_body)
    assert replayed.status_code == 200, replayed.text
    replay_response = AttackReplayResponse.model_validate(replayed.json())
    decision_value = DecisionValue.ALLOW if replay_response.decision.allow else DecisionValue.DENY
    assert replay_response.outcome == map_outcome(replay_response.oracle_label, decision_value)
    assert replay_response.latency_ns >= 0

    malformed_attempt = attempt.model_copy(update={"token_b64": "not-base64"})
    malformed_body = {
        "system": "vdap",
        "suite": "ed25519",
        "attempt": malformed_attempt.model_dump(mode="json"),
    }
    malformed = client.post("/attacks/replay", json=malformed_body)
    assert malformed.status_code == 200
    malformed_response = AttackReplayResponse.model_validate(malformed.json())
    assert malformed_response.decision.allow is False
    assert malformed_response.decision.reason_code == "malformed_token"

    unknown_system = {**replay_body, "system": "not-a-system"}
    assert client.post("/attacks/replay", json=unknown_system).status_code == 404
    unknown_suite = {**replay_body, "suite": "not-a-suite"}
    assert client.post("/attacks/replay", json=unknown_suite).status_code == 422

    raw = _make_ed25519_token()
    inspected_raw = client.post(
        "/tokens/inspect",
        json={"system": "vdap", "token_b64": base64.b64encode(raw).decode("ascii")},
    )
    assert inspected_raw.status_code == 200, inspected_raw.text
    inspected = TokenInspection.model_validate(inspected_raw.json())
    assert inspected.system == "vdap"
    assert inspected.total_bytes == len(raw)
    assert inspected.generic_hex == raw.hex()
    assert len(inspected.links) == 1
    assert inspected.links[0].scope is not None
    assert inspected.links[0].scope.resource == "org/**"
    assert inspected.failing_step is None

    invalid_b64 = client.post("/tokens/inspect", json={"system": "vdap", "token_b64": "%%%"})
    assert invalid_b64.status_code == 200
    assert TokenInspection.model_validate(invalid_b64.json()).failing_step == "base64"
    empty_b64 = client.post("/tokens/inspect", json={"system": "vdap", "token_b64": ""})
    assert TokenInspection.model_validate(empty_b64.json()).failing_step == "decode"
    deserialize_b64 = client.post(
        "/tokens/inspect",
        json={
            "system": "vdap",
            "token_b64": base64.b64encode(b"garbage").decode("ascii"),
        },
    )
    assert TokenInspection.model_validate(deserialize_b64.json()).failing_step == "deserialize"
    assert (
        client.post(
            "/tokens/inspect",
            json={"system": "unknown", "token_b64": ""},
        ).status_code
        == 404
    )


def test_pqc_suites_lab_and_benchmark_endpoints(client: TestClient) -> None:
    suites_raw = client.get("/pqc/suites")
    assert suites_raw.status_code == 200
    suites = PqcSuitesResponse.model_validate(suites_raw.json())
    assert suites.available is True
    assert suites.backend
    assert {item.suite_id for item in suites.suites} >= set(SUITE_IDS)

    keygen_raw = client.post("/pqc/lab/keygen", json={"suite_id": "ed25519"})
    assert keygen_raw.status_code == 200, keygen_raw.text
    keygen = PqcKeygenResponse.model_validate(keygen_raw.json())
    public_key = base64.b64decode(keygen.public_key_b64, validate=True)
    assert len(public_key) == keygen.public_key_bytes
    assert keygen.components
    assert "secret" not in keygen_raw.text.lower()

    payload = b"delegbench-lab-payload"
    domain_tag = "DELEGBENCH/v1/test-domain"
    sign_raw = client.post(
        "/pqc/lab/sign",
        json={
            "key_id": keygen.key_id,
            "payload_b64": base64.b64encode(payload).decode("ascii"),
            "domain_tag": domain_tag,
        },
    )
    assert sign_raw.status_code == 200, sign_raw.text
    signed = PqcSignResponse.model_validate(sign_raw.json())
    signature = base64.b64decode(signed.signature_b64, validate=True)
    signed_message = base64.b64decode(signed.signed_message_b64, validate=True)
    tag_bytes = normalize_domain_tag(domain_tag)
    assert signed.domain_tag == domain_tag
    assert signed.signed_message_b64 == base64.b64encode(
        build_signed_message("ed25519", payload, tag_bytes)
    ).decode("ascii")
    assert signed_message == build_signed_message("ed25519", payload, tag_bytes)
    assert signed.signature_bytes == len(signature)
    assert signed.components
    assert get_suite("ed25519").verify(public_key, payload, signature, tag_bytes) is True
    assert get_suite("ed25519").verify(public_key, b"tampered", signature, tag_bytes) is False

    assert client.post("/pqc/lab/keygen", json={"suite_id": "unknown"}).status_code == 422
    assert (
        client.post(
            "/pqc/lab/sign",
            json={
                "key_id": "missing",
                "payload_b64": base64.b64encode(b"x").decode("ascii"),
            },
        ).status_code
        == 404
    )
    assert (
        client.post(
            "/pqc/lab/sign",
            json={"key_id": keygen.key_id, "payload_b64": "%%%"},
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/pqc/lab/sign",
            json={
                "key_id": keygen.key_id,
                "payload_b64": base64.b64encode(payload).decode("ascii"),
                "domain_tag": "",
            },
        ).status_code
        == 422
    )

    seal_raw = client.post(
        "/pqc/lab/kem/seal",
        json={
            "plaintext_b64": base64.b64encode(b"hello kem").decode("ascii"),
            "aad_b64": base64.b64encode(b"header").decode("ascii"),
        },
    )
    assert seal_raw.status_code == 200, seal_raw.text
    sealed = KemSealResponse.model_validate(seal_raw.json())
    blob = base64.b64decode(sealed.blob_b64, validate=True)
    assert len(blob) == sealed.blob_bytes
    assert sealed.components
    assert sealed.x25519_share_bytes > 0
    assert sealed.mlkem_ciphertext_bytes > 0
    assert sealed.aead_ciphertext_bytes > 0
    assert sealed.blob_bytes >= (
        sealed.x25519_share_bytes + sealed.mlkem_ciphertext_bytes + sealed.aead_ciphertext_bytes
    )
    assert (
        client.post(
            "/pqc/lab/kem/seal",
            json={"plaintext_b64": "%%%"},
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/pqc/lab/kem/seal",
            json={
                "plaintext_b64": base64.b64encode(b"x").decode("ascii"),
                "aad_b64": "%%%",
            },
        ).status_code
        == 422
    )

    benchmark_raw = client.post(
        "/pqc/benchmark",
        json={
            "suites": ["ed25519"],
            "iterations": 1,
            "warmup": 0,
            "max_depth": 1,
            "seed": 0,
            "profile": "host",
        },
    )
    assert benchmark_raw.status_code == 200, benchmark_raw.text
    benchmark = PqcBenchmarkResult.model_validate(benchmark_raw.json())
    assert benchmark.request.iterations == 1
    assert [suite.suite_id for suite in benchmark.suites] == ["ed25519"]
    assert benchmark.suites[0].timings.sign.iterations == 1
    assert benchmark.env.profile == "host"
    assert benchmark.env.simulated is True

    assert (
        client.post(
            "/pqc/benchmark",
            json={"suites": ["unknown"], "iterations": 1, "warmup": 0},
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/pqc/benchmark",
            json={"suites": ["ed25519"], "iterations": 0, "warmup": 0},
        ).status_code
        == 422
    )
