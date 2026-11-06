"""Contract-only FastAPI surface used to export OpenAPI.

N13 implements the real app in `src/delegbench/api/` against these request/response
models and paths. These handlers are never served; they exist only for schema export.
"""

from typing import Any

from fastapi import FastAPI, Path, Query
from fastapi.openapi.utils import get_openapi
from fastapi.responses import StreamingResponse
from pydantic.json_schema import models_json_schema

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
from contracts.enums import CONTRACT_VERSION
from contracts.inspection import TokenInspection, TokenInspectRequest
from contracts.models import RunConfig, RunInfo
from contracts.pqc import (
    KemSealRequest,
    KemSealResponse,
    PqcBenchmarkRequest,
    PqcBenchmarkResult,
    PqcKeygenRequest,
    PqcKeygenResponse,
    PqcSignRequest,
    PqcSignResponse,
    PqcSuitesResponse,
)
from contracts.registry import SCHEMA_MODELS
from contracts.results import EnvInfo, ResultsSummary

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


@app.get("/health", response_model=HealthResponse, tags=["system"])
def get_health() -> HealthResponse:
    raise NotImplementedError


@app.get("/protocols", response_model=ProtocolListResponse, tags=["protocols"])
def list_protocols() -> ProtocolListResponse:
    raise NotImplementedError


@app.get("/attacks", response_model=AttackListResponse, tags=["attacks"])
def list_attacks() -> AttackListResponse:
    raise NotImplementedError


@app.post(
    "/attacks/replay",
    response_model=AttackReplayResponse,
    responses=_NOT_FOUND,
    tags=["attacks"],
)
def replay_attack(body: AttackReplayRequest) -> AttackReplayResponse:
    raise NotImplementedError


@app.post("/runs", response_model=RunInfo, status_code=202, tags=["runs"])
def create_run(config: RunConfig) -> RunInfo:
    raise NotImplementedError


@app.get("/runs", response_model=RunListResponse, tags=["runs"])
def list_runs(
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> RunListResponse:
    raise NotImplementedError


@app.get("/runs/{run_id}", response_model=RunInfo, responses=_NOT_FOUND, tags=["runs"])
def get_run(run_id: str = Path(...)) -> RunInfo:
    raise NotImplementedError


@app.get(
    "/runs/{run_id}/summary",
    response_model=ResultsSummary,
    responses=_NOT_FOUND,
    tags=["runs"],
)
def get_run_summary(run_id: str = Path(...)) -> ResultsSummary:
    raise NotImplementedError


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
    speed: float = Query(default=1.0, ge=0.25, le=16.0, description="Playback speed multiplier."),
    from_seq: int = Query(default=0, ge=0, description="First sequence number to emit."),
) -> StreamingResponse:
    raise NotImplementedError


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
    raise NotImplementedError


@app.post("/pqc/benchmark", response_model=PqcBenchmarkResult, tags=["pqc"])
def run_pqc_benchmark(body: PqcBenchmarkRequest) -> PqcBenchmarkResult:
    raise NotImplementedError


@app.get("/pqc/suites", response_model=PqcSuitesResponse, tags=["pqc"])
def list_pqc_suites() -> PqcSuitesResponse:
    raise NotImplementedError


@app.post("/pqc/lab/keygen", response_model=PqcKeygenResponse, tags=["pqc-lab"])
def pqc_lab_keygen(body: PqcKeygenRequest) -> PqcKeygenResponse:
    raise NotImplementedError


@app.post("/pqc/lab/sign", response_model=PqcSignResponse, tags=["pqc-lab"])
def pqc_lab_sign(body: PqcSignRequest) -> PqcSignResponse:
    raise NotImplementedError


@app.post("/pqc/lab/kem/seal", response_model=KemSealResponse, tags=["pqc-lab"])
def pqc_lab_kem_seal(body: KemSealRequest) -> KemSealResponse:
    raise NotImplementedError


@app.get("/env", response_model=EnvInfo, tags=["system"])
def get_env() -> EnvInfo:
    raise NotImplementedError


@app.post("/tokens/inspect", response_model=TokenInspection, responses=_NOT_FOUND, tags=["tokens"])
def inspect_token(body: TokenInspectRequest) -> TokenInspection:
    raise NotImplementedError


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
