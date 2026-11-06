"""Determinism and contract-surface tests for schema, OpenAPI and TS export."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from contracts.enums import CONTRACT_VERSION

from contracts import export

REPO_ROOT = Path(__file__).resolve().parents[2]

REQUIRED_ENDPOINTS: dict[str, set[str]] = {
    "/protocols": {"get"},
    "/attacks": {"get"},
    "/runs": {"get", "post"},
    "/runs/{run_id}": {"get"},
    "/runs/{run_id}/summary": {"get"},
    "/runs/{run_id}/events": {"get"},
    "/runs/{run_id}/decisions": {"get"},
    "/pqc/benchmark": {"post"},
    "/pqc/suites": {"get"},
    "/env": {"get"},
}

SUPPLEMENTAL_ENDPOINTS: dict[str, set[str]] = {
    "/health": {"get"},
    "/tokens/inspect": {"post"},
    "/attacks/replay": {"post"},
    "/pqc/lab/keygen": {"post"},
    "/pqc/lab/sign": {"post"},
    "/pqc/lab/kem/seal": {"post"},
}


def test_schema_documents_are_deterministic_and_complete() -> None:
    first = export.build_schema_documents()
    second = export.build_schema_documents()
    assert first == second
    assert set(first) == {f"{name}.schema.json" for name in export.SCHEMA_MODELS}
    for filename, text in first.items():
        parsed = json.loads(text)
        assert isinstance(parsed, dict)
        assert text.endswith("\n")
        assert filename.endswith(".schema.json")


def test_openapi_is_deterministic_and_covers_endpoints() -> None:
    first = export.build_openapi_text()
    second = export.build_openapi_text()
    assert first == second
    spec = json.loads(first)
    assert spec["openapi"].startswith("3.")
    assert spec["info"]["version"] == CONTRACT_VERSION
    assert "simulation" in spec["info"]["description"].lower()

    paths = spec["paths"]
    for path, methods in {**REQUIRED_ENDPOINTS, **SUPPLEMENTAL_ENDPOINTS}.items():
        assert path in paths, f"missing path {path}"
        for method in methods:
            assert method in paths[path], f"missing {method.upper()} {path}"

    events = paths["/runs/{run_id}/events"]["get"]
    assert "text/event-stream" in events["responses"]["200"]["content"]
    params = {p["name"] for p in events.get("parameters", [])}
    assert {"run_id", "replay", "speed", "from_seq"} <= params

    decisions = paths["/runs/{run_id}/decisions"]["get"]
    decision_params = {p["name"] for p in decisions.get("parameters", [])}
    assert {"run_id", "offset", "limit"} <= decision_params

    assert "components" in spec and "schemas" in spec["components"]
    for required_schema in ("Event", "DecisionRecord", "ResultsSummary", "EnvInfo", "RunConfig"):
        assert required_schema in spec["components"]["schemas"]


def test_export_files_are_byte_identical_on_rerun(tmp_path: Path) -> None:
    schemas_dir = tmp_path / "schemas"
    openapi_path = tmp_path / "openapi.json"

    export.export_schemas(schemas_dir)
    export.export_openapi(openapi_path)
    first_files = {p.name: p.read_bytes() for p in sorted(schemas_dir.glob("*.schema.json"))}
    first_openapi = openapi_path.read_bytes()

    export.export_schemas(schemas_dir)
    export.export_openapi(openapi_path)
    second_files = {p.name: p.read_bytes() for p in sorted(schemas_dir.glob("*.schema.json"))}
    assert first_files == second_files
    assert first_openapi == openapi_path.read_bytes()
    assert len(first_files) == len(export.SCHEMA_MODELS)


def test_export_removes_stale_schema_files(tmp_path: Path) -> None:
    schemas_dir = tmp_path / "schemas"
    schemas_dir.mkdir()
    stale = schemas_dir / "OldModel.schema.json"
    stale.write_text("{}", encoding="utf-8")
    export.export_schemas(schemas_dir)
    assert not stale.exists()


def test_committed_schemas_openapi_and_ts_are_current() -> None:
    schemas_dir = REPO_ROOT / "contracts" / "schemas"
    for filename, expected in export.build_schema_documents().items():
        path = schemas_dir / filename
        assert path.exists(), f"missing generated schema {path}"
        assert path.read_text(encoding="utf-8") == expected, f"stale schema {filename}"

    openapi_path = REPO_ROOT / "contracts" / "openapi.json"
    assert openapi_path.exists()
    assert openapi_path.read_text(encoding="utf-8") == export.build_openapi_text()

    ts_path = REPO_ROOT / "ui" / "src" / "types" / "api.ts"
    assert ts_path.exists()
    ts_text = ts_path.read_text(encoding="utf-8")
    assert ts_text.strip()
    assert "openapi-typescript" in ts_text
    assert '"/runs/{run_id}/events"' in ts_text
    assert '"/pqc/suites"' in ts_text
    for path in REQUIRED_ENDPOINTS:
        assert f'"{path}"' in ts_text


def test_typescript_generation_is_reproducible(tmp_path: Path) -> None:
    if shutil.which("pnpm") is None:
        pytest.skip("pnpm not installed")
    openapi_path = REPO_ROOT / "contracts" / "openapi.json"
    ts_path = tmp_path / "api.ts"
    export.generate_ts(REPO_ROOT, openapi_path, ts_path)
    committed = (REPO_ROOT / "ui" / "src" / "types" / "api.ts").read_text(encoding="utf-8")
    assert ts_path.read_text(encoding="utf-8") == committed
