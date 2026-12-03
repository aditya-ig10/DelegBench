"""Held-out attack seed material generation (N12).

80% of the fixed 1..100 attack seed pool is public (see
:data:`delegbench.adversary.seeds.PUBLIC_ATTACK_SEEDS`); the remaining 20% is
reserved for held-out evaluation.  Held-out material is generated
deterministically into the gitignored ``src/delegbench/attacks/heldout/``
directory (see ``.gitignore``) and is intentionally not committed.

Public code performs no filesystem I/O.  This module is the single exception:
its :func:`generate_heldout_material` writer is the only place the adversary
package touches disk, and it writes only inside the requested output directory.
"""

from __future__ import annotations

import json
from pathlib import Path

from .rng import derive_seed
from .search import DEFAULT_BUDGETS, DEFAULT_SUITE
from .seeds import (
    ATTACK_SEED_BASE,
    ATTACK_SEED_POOL,
    HELDOUT_ATTACK_SEEDS,
    HELDOUT_FRACTION,
    PUBLIC_ATTACK_SEEDS,
    PUBLIC_FRACTION,
)
from .strategies import STRATEGY_NAMES

__all__ = [
    "default_heldout_dir",
    "generate_heldout_material",
    "heldout_manifest",
    "heldout_seed_material",
]


def default_heldout_dir() -> Path:
    """Return the gitignored held-out material directory."""

    return Path(__file__).resolve().parents[1] / "attacks" / "heldout"


def heldout_manifest() -> dict[str, object]:
    """Return the deterministic manifest describing the public/held-out split."""

    return {
        "version": 1,
        "description": (
            "Deterministic 80/20 public/held-out adaptive attack seed split. "
            "Generated material is gitignored and must not be committed."
        ),
        "source": "delegbench.adversary.heldout",
        "seed_pool": list(ATTACK_SEED_POOL),
        "seed_base": ATTACK_SEED_BASE,
        "public_fraction": PUBLIC_FRACTION,
        "heldout_fraction": HELDOUT_FRACTION,
        "public_count": len(PUBLIC_ATTACK_SEEDS),
        "heldout_count": len(HELDOUT_ATTACK_SEEDS),
        "public_seeds": list(PUBLIC_ATTACK_SEEDS),
        "heldout_seeds": list(HELDOUT_ATTACK_SEEDS),
        "default_suite": DEFAULT_SUITE,
        "budgets": list(DEFAULT_BUDGETS),
        "strategies": list(STRATEGY_NAMES),
    }


def heldout_seed_material(seed: int) -> dict[str, object]:
    """Return the deterministic held-out configuration for one reserved seed."""

    if seed not in HELDOUT_ATTACK_SEEDS:
        raise ValueError(f"seed {seed} is not in the held-out split")
    return {
        "seed": seed,
        "split": "heldout",
        "suite": DEFAULT_SUITE,
        "budgets": list(DEFAULT_BUDGETS),
        "strategies": list(STRATEGY_NAMES),
        "derived_seeds": {
            strategy: derive_seed(seed, "heldout", strategy) for strategy in STRATEGY_NAMES
        },
    }


def _write_json(path: Path, payload: dict[str, object]) -> None:
    path.write_text(
        json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True) + "\n",
        encoding="utf-8",
    )


def generate_heldout_material(output_dir: str | Path | None = None) -> Path:
    """Generate the manifest and per-seed held-out files; return the directory.

    The default output directory is gitignored
    (``src/delegbench/attacks/heldout/``).  Generation is deterministic and
    idempotent: re-running overwrites files with identical contents.
    """

    target = Path(output_dir) if output_dir is not None else default_heldout_dir()
    target.mkdir(parents=True, exist_ok=True)
    _write_json(target / "manifest.json", heldout_manifest())
    for seed in HELDOUT_ATTACK_SEEDS:
        _write_json(target / f"seed-{seed:03d}.json", heldout_seed_material(seed))
    return target
