"""Determinism tests for the N09 workload generator."""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
from pathlib import Path

from delegbench.workloads import config_for_preset, generate_preset, generate_workload

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_seed_1_standard_is_byte_identical_across_generations() -> None:
    first = generate_preset("standard", 1)
    second = generate_preset("standard", 1)
    assert first.canonical_json().encode("utf-8") == second.canonical_json().encode("utf-8")
    assert first.model_dump_json() == second.model_dump_json()
    assert first.model_dump(mode="json") == second.model_dump(mode="json")


def test_same_seed_twice_identical_via_config() -> None:
    config = config_for_preset("standard", 1)
    first = generate_workload(config)
    second = generate_workload(config)
    assert first.canonical_json() == second.canonical_json()


def test_different_seeds_differ() -> None:
    outputs = {generate_preset("standard", seed).canonical_json() for seed in (1, 2, 3)}
    assert len(outputs) == 3
    hashes = {hashlib.sha256(text.encode("utf-8")).hexdigest() for text in outputs}
    assert len(hashes) == 3


def test_all_presets_are_deterministic() -> None:
    for preset in ("quick", "standard", "full", "custom"):
        first = generate_preset(preset, 42)
        second = generate_preset(preset, 42)
        assert first.canonical_json() == second.canonical_json(), preset


def test_canonical_json_is_stable_across_processes() -> None:
    script = (
        "import hashlib;"
        "from delegbench.workloads import generate_preset;"
        "w=generate_preset('standard', 1);"
        "text=w.canonical_json()+'|'+w.model_dump_json();"
        "print(hashlib.sha256(text.encode('utf-8')).hexdigest())"
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(
        [str(REPO_ROOT / "src"), str(REPO_ROOT), env.get("PYTHONPATH", "")]
    )
    digests = set()
    for hash_seed in ("1", "12345"):
        env["PYTHONHASHSEED"] = hash_seed
        result = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            check=True,
            cwd=REPO_ROOT,
            env=env,
            text=True,
        )
        digests.add(result.stdout.strip())
    assert len(digests) == 1
    workload = generate_preset("standard", 1)
    expected_text = workload.canonical_json() + "|" + workload.model_dump_json()
    expected = hashlib.sha256(expected_text.encode("utf-8")).hexdigest()
    assert digests == {expected}


def test_canonical_json_normalizes_scope_actions_and_caveats() -> None:
    import json

    workload = generate_preset("quick", 5)
    payload = json.loads(workload.canonical_json())
    root_scope = payload["nodes"][0]["scope"]
    assert root_scope["actions"] == ["delete", "read", "write"]
    assert list(root_scope["caveats"]) == sorted(root_scope["caveats"])
    # Every serialized scope has sorted actions regardless of set iteration order.
    for node in payload["nodes"]:
        assert node["scope"]["actions"] == sorted(node["scope"]["actions"])
        assert list(node["scope"]["caveats"]) == sorted(node["scope"]["caveats"])
    for invocation in payload["invocations"]:
        assert invocation["revoked_set"] == sorted(invocation["revoked_set"])
        for scope in invocation["chain_scopes"]:
            assert scope["actions"] == sorted(scope["actions"])
