"""Tests for the 80/20 public/held-out seed split and held-out material writer."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from delegbench.adversary.heldout import (
    default_heldout_dir,
    generate_heldout_material,
    heldout_manifest,
    heldout_seed_material,
)
from delegbench.adversary.seeds import (
    ATTACK_SEED_POOL,
    HELDOUT_ATTACK_SEEDS,
    HELDOUT_FRACTION,
    PUBLIC_ATTACK_SEEDS,
    PUBLIC_FRACTION,
    is_public_seed,
    public_seeds,
    reserved_seeds,
)
from delegbench.adversary.strategies import STRATEGY_NAMES


def test_public_heldout_split_is_80_20_and_partitions_pool() -> None:
    assert tuple(range(1, 101)) == ATTACK_SEED_POOL
    assert len(PUBLIC_ATTACK_SEEDS) == 80
    assert len(HELDOUT_ATTACK_SEEDS) == 20
    assert len(PUBLIC_ATTACK_SEEDS) / len(ATTACK_SEED_POOL) == PUBLIC_FRACTION == 0.8
    assert len(HELDOUT_ATTACK_SEEDS) / len(ATTACK_SEED_POOL) == HELDOUT_FRACTION == 0.2
    assert set(PUBLIC_ATTACK_SEEDS).isdisjoint(HELDOUT_ATTACK_SEEDS)
    assert set(PUBLIC_ATTACK_SEEDS) | set(HELDOUT_ATTACK_SEEDS) == set(ATTACK_SEED_POOL)
    assert public_seeds() == PUBLIC_ATTACK_SEEDS
    assert reserved_seeds() == HELDOUT_ATTACK_SEEDS
    assert all(is_public_seed(seed) for seed in PUBLIC_ATTACK_SEEDS)
    assert not any(is_public_seed(seed) for seed in HELDOUT_ATTACK_SEEDS)
    assert not is_public_seed(0)
    assert not is_public_seed(101)


def test_manifest_documents_split_and_defaults() -> None:
    manifest = heldout_manifest()
    assert manifest["version"] == 1
    assert manifest["public_count"] == 80
    assert manifest["heldout_count"] == 20
    assert manifest["public_seeds"] == list(PUBLIC_ATTACK_SEEDS)
    assert manifest["heldout_seeds"] == list(HELDOUT_ATTACK_SEEDS)
    assert manifest["strategies"] == list(STRATEGY_NAMES)
    assert manifest["budgets"] == [10, 100, 1000, 10000]
    assert manifest["source"] == "delegbench.adversary.heldout"


def test_seed_material_is_deterministic_and_reserved_only() -> None:
    seed = HELDOUT_ATTACK_SEEDS[0]
    material = heldout_seed_material(seed)
    assert material == heldout_seed_material(seed)
    assert material["seed"] == seed
    assert material["split"] == "heldout"
    assert material["strategies"] == list(STRATEGY_NAMES)
    derived = material["derived_seeds"]
    assert isinstance(derived, dict)
    assert set(derived) == set(STRATEGY_NAMES)
    assert all(isinstance(value, int) for value in derived.values())
    with pytest.raises(ValueError):
        heldout_seed_material(PUBLIC_ATTACK_SEEDS[0])


def test_generate_heldout_material_writes_gitignored_directory(tmp_path: Path) -> None:
    target = generate_heldout_material(tmp_path / "heldout")
    assert target == tmp_path / "heldout"
    manifest_path = target / "manifest.json"
    assert manifest_path.is_file()
    assert json.loads(manifest_path.read_text(encoding="utf-8")) == heldout_manifest()
    seed_files = sorted(path.name for path in target.glob("seed-*.json"))
    assert seed_files == [f"seed-{seed:03d}.json" for seed in HELDOUT_ATTACK_SEEDS]
    for seed in HELDOUT_ATTACK_SEEDS:
        payload = json.loads((target / f"seed-{seed:03d}.json").read_text(encoding="utf-8"))
        assert payload == heldout_seed_material(seed)
    # Generation is idempotent.
    again = generate_heldout_material(tmp_path / "heldout")
    assert again == target
    assert json.loads(manifest_path.read_text(encoding="utf-8")) == heldout_manifest()


def test_default_heldout_dir_and_gitignore() -> None:
    heldout_dir = default_heldout_dir()
    assert heldout_dir.parts[-2:] == ("attacks", "heldout")
    repo_root = Path(__file__).resolve().parents[2]
    ignored = (repo_root / ".gitignore").read_text(encoding="utf-8")
    assert "src/delegbench/attacks/heldout/" in ignored
