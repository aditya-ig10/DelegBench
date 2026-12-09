"""Fixtures for FastAPI contract tests; every test uses an isolated results root."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from delegbench.api.app import _LAB_KEYS, app


@pytest.fixture
def results_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    directory = tmp_path / "results"
    monkeypatch.setenv("DELEGBENCH_RESULTS_DIR", str(directory))
    return directory


@pytest.fixture
def client(results_dir: Path) -> Iterator[TestClient]:
    _LAB_KEYS.clear()
    with TestClient(app) as test_client:
        yield test_client
    _LAB_KEYS.clear()
