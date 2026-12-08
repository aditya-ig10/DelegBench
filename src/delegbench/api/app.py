"""DelegBench FastAPI application (N13).

Implements the frozen contract surface in ``contracts/openapi_app.py``: run
management, SSE event stream, attack replay, token inspection and PQC
benchmark/lab endpoints. All keys and lab key material live in memory only.
"""

from __future__ import annotations

import asyncio
import base64
import json
import threading
import uuid
from dataclasses import dataclass
from typing import Any

from contracts.api import (
    AttackListResponse,
    AttackReplayRequest,
    AttackReplayResponse,
    DecisionPage,
    ErrorResponse,
    HealthResponse,
    ProtocolListResponse,
    RunListResponse,
)
from contracts.enums import CONTRACT_VERSION, RunStatus
from contracts.inspection import TokenInspection, TokenInspectRequest
from contracts.models import RunConfig, RunInfo
from contracts.pqc import (
    KemSealRequest,
    KemSealResponse,
    PqcBenchmarkRequest,
    PqcBenchmarkResult,
    PqcComponentKey,
    PqcKeygenRequest,
    PqcKeygenResponse,
    PqcSignRequest,
    PqcSignResponse,
    PqcSuiteInfo,
    PqcSuitesResponse,
    SignatureComponent,
)
from contracts.registry import SCHEMA_MODELS
from contracts.results import EnvInfo, ResultsSummary
from fastapi import FastAPI, HTTPException, Path, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.openapi.utils import get_openapi
from fastapi.responses import StreamingResponse
from pydantic.json_schema import models_json_schema

from delegbench.attacks import ATTACK_INFOS
from delegbench.attacks.post_freeze import POST_FREEZE_INFOS
from delegbench.attacks.registry import class_ids as attack_class_ids
from delegbench.harness.env import collect_env
from delegbench.harness.inspection import inspect_token_b64
from delegbench.harness.runner import replay_attempt, start_run, validate_run_config
from delegbench.harness.store import RunStore
from delegbench.harness.systems import protocol_infos
from delegbench.pqc.domain import build_signed_message, normalize_domain_tag
from delegbench.pqc.errors import PqcError
from delegbench.pqc.kem import KEM_COMPONENTS, seal_envelope
from delegbench.pqc.kem import keygen as kem_keygen
from delegbench.pqc.liboqs_backend import default_mechanisms
from delegbench.pqc.registry import (
    SUITE_IDS,
    get_suite,
    suite_infos,
)
from delegbench.pqc.suites import HybridSuite

_NOT_FOUND: dict[int | str, dict[str, Any]] = {
    404: {"model": ErrorResponse, "description": "Not found"}
}
_SSE_RESPONSE: dict[int | str, dict[str, Any]] = {
    200: {
        "description": (
            "Server-sent events. Each `data:` frame is one Event JSON object in `seq` order."
        ),
        "content": {"text/event-stream": {"schema": {"type": "string"}}},
    },
    404: {"model": ErrorResponse, "description": "Not found"},
}

app = FastAPI(
    title="DelegBench API",
    version=CONTRACT_VERSION,
    description=(
        "Contract surface for DelegBench. All runs are simulations; keys live in memory "
        "and nothing here is production-ready."
    ),
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:4173",
        "http://127.0.0.1:4173",
    ],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@dataclass(frozen=True)
class _LabKey:
    suite_id: str
    public_key: bytes
    secret_key: bytes


_LAB_KEYS: dict[str, _LabKey] = {}
_LAB_LOCK = threading.Lock()


def _store() -> RunStore:
    return RunStore()


def _background_run(run_id: str, config: RunConfig, store: RunStore) -> None:
    from delegbench.harness.runner import execute_run

    try:
        execute_run(run_id, config, store)
    except Exception:
        return


def _decode_b64_strict(value: str, field_name: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except Exception as exc:
        raise HTTPException(status_code=422, detail=f"{field_name} must be valid base64") from exc


def _suite_components_for_pk(suite: Any, public_key: bytes) -> list[PqcComponentKey]:
    if isinstance(suite, HybridSuite):
        parts = _decode_hybrid_parts(public_key, len(suite.primitives))
        if parts is not None:
            return [
                PqcComponentKey(
                    algorithm=str(getattr(primitive, "name", suite.name)),
                    public_key_b64=base64.b64encode(part).decode("ascii"),
                    public_key_bytes=len(part),
                )
                for primitive, part in zip(suite.primitives, parts, strict=True)
            ]
    primitive = getattr(suite, "primitive", None)
    algorithm = str(getattr(primitive, "name", suite.name))
    return [
        PqcComponentKey(
            algorithm=algorithm,
            public_key_b64=base64.b64encode(public_key).decode("ascii"),
            public_key_bytes=len(public_key),
        )
    ]


def _decode_hybrid_parts(blob: bytes, count: int) -> list[bytes] | None:
    from delegbench.pqc.encoding import decode_components

    return decode_components(blob, count)


def _signature_components(
    suite: Any,
    public_key: bytes,
    signature: bytes,
) -> list[SignatureComponent]:
    if isinstance(suite, HybridSuite):
        sig_parts = _decode_hybrid_parts(signature, len(suite.primitives))
        pk_parts = _decode_hybrid_parts(public_key, len(suite.primitives))
        if sig_parts is not None and pk_parts is not None:
            return [
                SignatureComponent(
                    algorithm=str(getattr(primitive, "name", suite.name)),
                    signature_b64=base64.b64encode(sig_part).decode("ascii"),
                    signature_bytes=len(sig_part),
                    public_key_b64=base64.b64encode(pk_part).decode("ascii"),
                )
                for primitive, sig_part, pk_part in zip(
                    suite.primitives, sig_parts, pk_parts, strict=True
                )
            ]
    primitive = getattr(suite, "primitive", None)
    return [
        SignatureComponent(
            algorithm=str(getattr(primitive, "name", suite.name)),
            signature_b64=base64.b64encode(signature).decode("ascii"),
            signature_bytes=len(signature),
            public_key_b64=base64.b64encode(public_key).decode("ascii"),
        )
    ]


@app.get("/health", response_model=HealthResponse, tags=["system"])
def get_health() -> HealthResponse:
    return HealthResponse(status="ok", version=CONTRACT_VERSION, simulated=True)


@app.get("/protocols", response_model=ProtocolListResponse, tags=["protocols"])
def list_protocols() -> ProtocolListResponse:
    return ProtocolListResponse(protocols=protocol_infos())


@app.get("/attacks", response_model=AttackListResponse, tags=["attacks"])
def list_attacks() -> AttackListResponse:
    return AttackListResponse(
        attacks=[*ATTACK_INFOS, *POST_FREEZE_INFOS],
        class_ids=attack_class_ids(),
    )


@app.post(
    "/attacks/replay",
    response_model=AttackReplayResponse,
    responses=_NOT_FOUND,
    tags=["attacks"],
)
def replay_attack(body: AttackReplayRequest) -> AttackReplayResponse:
    from delegbench.harness.systems import validate_system

    try:
        validate_system(body.system)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    if body.suite is not None and body.suite not in SUITE_IDS:
        raise HTTPException(status_code=422, detail=f"unknown suite {body.suite!r}")
    try:
        return replay_attempt(body.system, body.suite, body.attempt)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except (PqcError, KeyError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/runs", response_model=RunInfo, status_code=202, tags=["runs"])
def create_run(config: RunConfig) -> RunInfo:
    try:
        validate_run_config(config)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    store = _store()
    try:
        return start_run(config, store=store)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.get("/runs", response_model=RunListResponse, tags=["runs"])
def list_runs(
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> RunListResponse:
    runs, total = _store().list_runs(limit=limit, offset=offset)
    return RunListResponse(runs=runs, total=total)


@app.get("/runs/{run_id}", response_model=RunInfo, responses=_NOT_FOUND, tags=["runs"])
def get_run(run_id: str = Path(...)) -> RunInfo:
    info = _store().get_run(run_id)
    if info is None:
        raise HTTPException(status_code=404, detail="run not found")
    return info


@app.get(
    "/runs/{run_id}/summary",
    response_model=ResultsSummary,
    responses=_NOT_FOUND,
    tags=["runs"],
)
def get_run_summary(run_id: str = Path(...)) -> ResultsSummary:
    store = _store()
    if store.get_run(run_id) is None:
        raise HTTPException(status_code=404, detail="run not found")
    summary = store.read_summary(run_id)
    if summary is None:
        raise HTTPException(status_code=404, detail="run summary not available")
    return summary


@app.get(
    "/runs/{run_id}/events",
    response_class=StreamingResponse,
    response_model=None,
    responses=_SSE_RESPONSE,
    tags=["events"],
)
def stream_run_events(
    run_id: str = Path(...),
    replay: bool = Query(default=True, description="Replay stored events before following live."),
    speed: float = Query(
        default=1.0,
        ge=0.25,
        le=16.0,
        description="Playback speed multiplier.",
    ),
    from_seq: int = Query(default=0, ge=0, description="First sequence number to emit."),
) -> StreamingResponse:
    store = _store()
    if store.get_run(run_id) is None:
        raise HTTPException(status_code=404, detail="run not found")

    def frame(event: dict[str, object]) -> str:
        encoded = json.dumps(event, separators=(",", ":"), ensure_ascii=False)
        return f"data: {encoded}\n\n"

    async def event_stream() -> Any:
        cursor = from_seq
        if not replay:
            existing = store.read_events(run_id, from_seq=from_seq)
            for event in existing:
                seq = event.get("seq")
                if isinstance(seq, int):
                    cursor = max(cursor, seq + 1)

        terminal = {RunStatus.COMPLETED, RunStatus.FAILED, RunStatus.CANCELLED}
        while True:
            events = store.read_events(run_id, from_seq=cursor)
            for event in events:
                seq = event.get("seq")
                if isinstance(seq, int):
                    if seq < cursor:
                        continue
                    cursor = seq + 1
                yield frame(event)
            info = store.get_run(run_id)
            if info is None or info.status in terminal:
                # Final drain catches events written concurrently with terminal status.
                info = store.get_run(run_id)
                for event in store.read_events(run_id, from_seq=cursor):
                    seq = event.get("seq")
                    if isinstance(seq, int):
                        cursor = max(cursor, seq + 1)
                    yield frame(event)
                break
            await asyncio.sleep(max(0.02, 0.1 / speed))

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.get(
    "/runs/{run_id}/decisions",
    response_model=DecisionPage,
    responses=_NOT_FOUND,
    tags=["runs"],
)
def get_run_decisions(
    run_id: str = Path(...),
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=1000),
    system: str | None = Query(default=None, description="Optional system filter."),
    attack_id: str | None = Query(default=None, description="Optional attack id filter."),
) -> DecisionPage:
    store = _store()
    if store.get_run(run_id) is None:
        raise HTTPException(status_code=404, detail="run not found")
    items, total = store.get_decisions(
        run_id,
        offset=offset,
        limit=limit,
        system=system,
        attack_id=attack_id,
    )
    return DecisionPage(items=items, total=total, offset=offset, limit=limit)


@app.post("/pqc/benchmark", response_model=PqcBenchmarkResult, tags=["pqc"])
def run_pqc_benchmark(body: PqcBenchmarkRequest) -> PqcBenchmarkResult:
    from delegbench.pqc.bench import run_benchmark

    try:
        return run_benchmark(body)
    except (PqcError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.get("/pqc/suites", response_model=PqcSuitesResponse, tags=["pqc"])
def list_pqc_suites() -> PqcSuitesResponse:
    try:
        resolved = default_mechanisms()
        suites: list[PqcSuiteInfo] = suite_infos()
    except PqcError:
        return PqcSuitesResponse(
            suites=[],
            backend="unavailable",
            liboqs_version=None,
            available=False,
        )
    return PqcSuitesResponse(
        suites=suites,
        backend=resolved.backend,
        liboqs_version=resolved.liboqs_version,
        available=True,
    )


@app.post("/pqc/lab/keygen", response_model=PqcKeygenResponse, tags=["pqc-lab"])
def pqc_lab_keygen(body: PqcKeygenRequest) -> PqcKeygenResponse:
    try:
        suite = get_suite(body.suite_id)
        public_key, secret_key = suite.keygen()
        components = _suite_components_for_pk(suite, public_key)
    except (PqcError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    key_id = f"lab-key-{uuid.uuid4().hex[:16]}"
    with _LAB_LOCK:
        _LAB_KEYS[key_id] = _LabKey(
            suite_id=body.suite_id,
            public_key=public_key,
            secret_key=secret_key,
        )
    return PqcKeygenResponse(
        key_id=key_id,
        suite_id=body.suite_id,
        public_key_b64=base64.b64encode(public_key).decode("ascii"),
        public_key_bytes=len(public_key),
        components=components,
    )


@app.post("/pqc/lab/sign", response_model=PqcSignResponse, tags=["pqc-lab"])
def pqc_lab_sign(body: PqcSignRequest) -> PqcSignResponse:
    with _LAB_LOCK:
        material = _LAB_KEYS.get(body.key_id)
    if material is None:
        raise HTTPException(status_code=404, detail="key_id not found")
    payload = _decode_b64_strict(body.payload_b64, "payload_b64")
    try:
        tag_bytes = normalize_domain_tag(body.domain_tag)
        suite = get_suite(material.suite_id)
        signed_message = build_signed_message(suite.name, payload, tag_bytes)
        signature = suite.sign(material.secret_key, payload, tag_bytes)
        components = _signature_components(
            suite,
            material.public_key,
            signature,
        )
    except (PqcError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return PqcSignResponse(
        suite_id=material.suite_id,
        domain_tag=tag_bytes.decode("utf-8", errors="replace"),
        signed_message_b64=base64.b64encode(signed_message).decode("ascii"),
        signature_b64=base64.b64encode(signature).decode("ascii"),
        signature_bytes=len(signature),
        components=components,
    )


@app.post("/pqc/lab/kem/seal", response_model=KemSealResponse, tags=["pqc-lab"])
def pqc_lab_kem_seal(body: KemSealRequest) -> KemSealResponse:
    plaintext = _decode_b64_strict(body.plaintext_b64, "plaintext_b64")
    aad = _decode_b64_strict(body.aad_b64, "aad_b64") if body.aad_b64 is not None else b""
    try:
        public_key, _secret_key = kem_keygen()
        envelope = seal_envelope(public_key, plaintext, aad)
    except (PqcError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return KemSealResponse(
        blob_b64=base64.b64encode(envelope.blob).decode("ascii"),
        blob_bytes=len(envelope.blob),
        x25519_share_bytes=envelope.x25519_share_bytes,
        mlkem_ciphertext_bytes=envelope.mlkem_ciphertext_bytes,
        aead_ciphertext_bytes=envelope.aead_ciphertext_bytes,
        components=list(KEM_COMPONENTS),
    )


@app.get("/env", response_model=EnvInfo, tags=["system"])
def get_env() -> EnvInfo:
    return collect_env(seeds=(), suites=list(SUITE_IDS), profile="host")


@app.post("/tokens/inspect", response_model=TokenInspection, responses=_NOT_FOUND, tags=["tokens"])
def inspect_token(body: TokenInspectRequest) -> TokenInspection:
    try:
        return inspect_token_b64(body.system, body.token_b64)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


def _build_openapi() -> dict[str, Any]:
    schema: dict[str, Any] = get_openapi(
        title=app.title,
        version=app.version,
        description=app.description,
        routes=app.routes,
    )
    _, definitions = models_json_schema(
        [(model, "validation") for model in SCHEMA_MODELS.values()],
        ref_template="#/components/schemas/{model}",
    )
    components = schema.setdefault("components", {}).setdefault("schemas", {})
    for name, definition in definitions.get("$defs", {}).items():
        components.setdefault(name, definition)
    return schema


def custom_openapi() -> dict[str, Any]:
    if app.openapi_schema is not None:
        return app.openapi_schema
    app.openapi_schema = _build_openapi()
    return app.openapi_schema


app.openapi = custom_openapi  # type: ignore[method-assign]


__all__ = ["app"]
