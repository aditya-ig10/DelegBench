"""Environment metadata collector for results bundles (N13)."""

from __future__ import annotations

import importlib.metadata
from collections.abc import Sequence
from datetime import UTC, datetime

from contracts.pqc import PqcBenchmarkRequest
from contracts.results import EnvInfo

from delegbench.pqc.bench import build_env_info
from delegbench.pqc.registry import SUITE_IDS

_PINNED_LIBRARIES: tuple[str, ...] = (
    "biscuit-python",
    "capweave",
    "cryptography",
    "fastapi",
    "httpx",
    "liboqs-python",
    "mypy",
    "numpy",
    "pydantic",
    "pyarrow",
    "pyjwt",
    "pymacaroons",
    "pytest",
    "ruff",
    "sse-starlette",
    "typer",
    "uvicorn",
)


def _dist_version(name: str) -> str:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return "not-installed"


def _iso_now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def collect_env(
    *,
    seeds: Sequence[int] = (),
    suites: Sequence[str] | None = None,
    profile: str = "host",
    timestamp: str | None = None,
) -> EnvInfo:
    """Collect pinned environment metadata and seed provenance for a bundle."""

    resolved_suites = list(suites) if suites else list(SUITE_IDS)
    request = PqcBenchmarkRequest(
        suites=resolved_suites,
        iterations=1,
        warmup=0,
        seed=int(seeds[0]) if seeds else 0,
        profile="edge" if profile == "edge" else "host",
    )
    base = build_env_info(request, resolved_suites)
    libraries = dict(base.libraries)
    for name in _PINNED_LIBRARIES:
        libraries[name] = _dist_version(name)
    # Ensure the canonical package names remain present even if metadata lookup fails.
    for name in ("cryptography", "liboqs-python", "liboqs", "pydantic", "delegbench"):
        libraries.setdefault(name, _dist_version(name))
    return base.model_copy(
        update={
            "timestamp": timestamp or base.timestamp or _iso_now(),
            "libraries": dict(sorted(libraries.items())),
            "seeds": sorted({int(seed) for seed in seeds}),
            "pqc_suites": resolved_suites,
            "profile": "edge" if profile == "edge" else "host",
        }
    )
