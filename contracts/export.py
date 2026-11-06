"""Deterministic contract exporter: JSON Schemas, OpenAPI and TypeScript types.

Usage:
    uv run python -m contracts.export --ts ui/src/types/api.ts
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from contracts.openapi_app import app as openapi_app
from contracts.registry import SCHEMA_MODELS

__all__ = ["SCHEMA_MODELS"]


def _dump(document: Any) -> str:
    return json.dumps(document, sort_keys=True, indent=2, ensure_ascii=False) + "\n"


def build_schema_documents() -> dict[str, str]:
    """Return `{filename: json_text}` keyed by `Model.schema.json`, sorted by name."""

    return {
        f"{name}.schema.json": _dump(SCHEMA_MODELS[name].model_json_schema())
        for name in sorted(SCHEMA_MODELS)
    }


def build_openapi_text() -> str:
    return _dump(openapi_app.openapi())


def export_schemas(directory: Path) -> list[Path]:
    documents = build_schema_documents()
    directory.mkdir(parents=True, exist_ok=True)
    for stale in directory.glob("*.schema.json"):
        if stale.name not in documents:
            stale.unlink()
    written: list[Path] = []
    for filename, text in documents.items():
        path = directory / filename
        path.write_text(text, encoding="utf-8")
        written.append(path)
    return written


def export_openapi(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(build_openapi_text(), encoding="utf-8")
    return path


def generate_ts(repo_root: Path, openapi_path: Path, ts_path: Path) -> Path:
    ts_path.parent.mkdir(parents=True, exist_ok=True)
    command = [
        "pnpm",
        "-C",
        str(repo_root / "ui"),
        "exec",
        "openapi-typescript",
        str(openapi_path),
        "-o",
        str(ts_path),
    ]
    result = subprocess.run(
        command,
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"openapi-typescript failed ({result.returncode}): {result.stderr or result.stdout}"
        )
    return ts_path


def export_all(repo_root: Path, ts_path: Path | None = None) -> None:
    export_schemas(repo_root / "contracts" / "schemas")
    openapi_path = export_openapi(repo_root / "contracts" / "openapi.json")
    if ts_path is not None:
        generate_ts(repo_root, openapi_path, ts_path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m contracts.export")
    parser.add_argument(
        "--ts",
        type=Path,
        default=None,
        help="Write generated TypeScript types to this path (requires pnpm).",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=None,
        help="Repository root (defaults to the parent of the contracts package).",
    )
    args = parser.parse_args(argv)
    repo_root = (args.repo_root or Path(__file__).resolve().parent.parent).resolve()
    ts_path: Path | None = None
    if args.ts is not None:
        ts_path = args.ts if args.ts.is_absolute() else (Path.cwd() / args.ts).resolve()
    export_all(repo_root, ts_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
