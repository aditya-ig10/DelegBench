"""Deterministic 80/20 public/held-out attack seed split.

The full attack seed pool is 100 integer seeds (1..100). Seeds whose zero-based
position satisfies ``position % 5 == 4`` are reserved for the held-out split
(20 seeds, exactly 20%). The remaining 80 seeds are public and listed in
:data:`PUBLIC_ATTACK_SEEDS`.

Held-out seeds are never embedded in public adaptive results. Material for the
held-out split is generated deterministically under the gitignored
``src/delegbench/attacks/heldout/`` directory by
:func:`delegbench.adversary.heldout.generate_heldout_material`.
"""

from __future__ import annotations

ATTACK_SEED_BASE = 1
ATTACK_SEED_POOL: tuple[int, ...] = tuple(range(1, 101))
PUBLIC_FRACTION = 0.8
HELDOUT_FRACTION = 0.2
_SPLIT_MODULUS = 5
_HELDOUT_SLOT = 4


def _is_reserved(seed: int) -> bool:
    position = seed - ATTACK_SEED_BASE
    return (
        position >= 0
        and position < len(ATTACK_SEED_POOL)
        and (position % _SPLIT_MODULUS == _HELDOUT_SLOT)
    )


def public_seeds() -> tuple[int, ...]:
    """Return the 80 public attack seeds in ascending order."""

    return tuple(seed for seed in ATTACK_SEED_POOL if not _is_reserved(seed))


def reserved_seeds() -> tuple[int, ...]:
    """Return the 20 reserved held-out attack seeds in ascending order."""

    return tuple(seed for seed in ATTACK_SEED_POOL if _is_reserved(seed))


PUBLIC_ATTACK_SEEDS: tuple[int, ...] = public_seeds()
HELDOUT_ATTACK_SEEDS: tuple[int, ...] = reserved_seeds()
_PUBLIC_SEED_SET: frozenset[int] = frozenset(PUBLIC_ATTACK_SEEDS)


def is_public_seed(seed: int) -> bool:
    """Return whether ``seed`` belongs to the public 80% split."""

    return seed in _PUBLIC_SEED_SET


__all__ = [
    "ATTACK_SEED_BASE",
    "ATTACK_SEED_POOL",
    "HELDOUT_FRACTION",
    "PUBLIC_ATTACK_SEEDS",
    "PUBLIC_FRACTION",
    "is_public_seed",
    "public_seeds",
    "reserved_seeds",
]
