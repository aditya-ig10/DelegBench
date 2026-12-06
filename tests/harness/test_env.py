"""Tests for environment metadata collected into every results bundle."""

from __future__ import annotations

import importlib.metadata

import pytest
from contracts.results import EnvInfo

from delegbench.harness import env as env_module
from delegbench.harness.env import _PINNED_LIBRARIES, _dist_version, collect_env
from delegbench.pqc.registry import SUITE_IDS


def test_collect_env_records_pinned_libraries_seeds_and_suites() -> None:
    timestamp = "2026-01-02T03:04:05Z"
    env = collect_env(
        seeds=[3, 1, 3],
        suites=["ed25519"],
        profile="edge",
        timestamp=timestamp,
    )
    assert isinstance(env, EnvInfo)
    assert env.schema_version == 1
    assert env.timestamp == timestamp
    assert env.seeds == [1, 3]
    assert env.pqc_suites == ["ed25519"]
    assert env.profile == "edge"
    assert env.simulated is True
    assert env.python_version
    assert env.python_implementation
    assert env.platform_arch
    assert env.os
    assert env.hardware.logical_cores is None or env.hardware.logical_cores >= 0
    assert "cryptography" in env.libraries
    assert env.libraries["cryptography"] != ""
    for name in _PINNED_LIBRARIES:
        assert name in env.libraries
        assert isinstance(env.libraries[name], str)
        assert env.libraries[name] != ""
    dumped_keys = set(env.model_dump(mode="json"))
    assert not {"secret", "secrets", "private_key", "secret_key"} & dumped_keys


def test_collect_env_defaults_and_profile_host() -> None:
    env = collect_env()
    assert env.seeds == []
    assert env.pqc_suites == list(SUITE_IDS)
    assert env.profile == "host"
    assert env.timestamp
    assert env.git_dirty in (None, True, False)


def test_dist_version_returns_sentinel_for_missing_package(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def missing(name: str) -> str:
        raise importlib.metadata.PackageNotFoundError(name)

    monkeypatch.setattr(env_module.importlib.metadata, "version", missing)
    assert _dist_version("definitely-missing-package") == "not-installed"
