"""Registry and public generator API for the frozen N10 attack suite.

Public API
----------
``ATTACK_INFOS`` / ``all_infos()``
    Ordered metadata for all concrete attack ids (one :class:`AttackInfo` each).
    Every info validates ``class_number`` against ``contracts.enums`` and has
    ``expected_secure_outcome == "deny"``.
``get_attack_info(attack_id)`` / ``get_class_id(attack_id)``
    Lookup by concrete attack id or by one of the 15 :class:`AttackClassId`
    values.
``attacks_for_class(class_id)``
    All concrete attack infos belonging to a class.
``generate_attack(attack_id, ctx)``
    Run one concrete attack generator against an ``AttackContext`` and return
    one or more validated ``AttackAttempt`` objects.
``generate_class(class_id, ctx)`` / ``generate_all(ctx)``
    Aggregate versions for the harness and the adaptive adversary (N12).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from types import ModuleType
from typing import cast

from contracts.enums import ATTACK_CLASS_NUMBERS, AttackClassId
from contracts.models import AttackAttempt, AttackInfo

from . import (
    caveat_stripping,
    chain_splicing,
    confused_deputy,
    cross_layer_mcp_to_a2a,
    depth_abuse,
    expiry_edge,
    forged_signature,
    link_reordering,
    replay,
    scope_widening,
    semantic_fragmentation,
    stolen_token_no_key,
    suite_downgrade,
    toctou,
    use_after_revoke,
)
from .context import AttackContext

_MODULES: tuple[ModuleType, ...] = (
    scope_widening,
    caveat_stripping,
    forged_signature,
    replay,
    chain_splicing,
    link_reordering,
    confused_deputy,
    use_after_revoke,
    depth_abuse,
    stolen_token_no_key,
    expiry_edge,
    toctou,
    suite_downgrade,
    cross_layer_mcp_to_a2a,
    semantic_fragmentation,
)

ATTACK_INFOS: tuple[AttackInfo, ...] = tuple(info for module in _MODULES for info in module.INFOS)

ATTACK_REGISTRY: Mapping[str, AttackInfo] = {info.id: info for info in ATTACK_INFOS}

if len(ATTACK_REGISTRY) != len(ATTACK_INFOS):
    raise RuntimeError("duplicate attack id in N10 registry")

_MODULE_BY_ID: Mapping[str, ModuleType] = {
    info.id: module for module in _MODULES for info in module.INFOS
}

INFOS_BY_CLASS: Mapping[AttackClassId, tuple[AttackInfo, ...]] = {
    class_id: tuple(info for info in ATTACK_INFOS if info.class_id == class_id)
    for class_id in AttackClassId
}

ALL_ATTACK_IDS: tuple[str, ...] = tuple(info.id for info in ATTACK_INFOS)


def all_infos() -> list[AttackInfo]:
    """Return metadata for every frozen attack id in registry order."""

    return list(ATTACK_INFOS)


def attack_ids() -> list[str]:
    """Return every concrete attack id in registry order."""

    return list(ALL_ATTACK_IDS)


def class_ids() -> list[str]:
    """Return the 15 attack class identifiers in contract order."""

    return [class_id.value for class_id in AttackClassId]


def get_attack_info(attack_id: str) -> AttackInfo:
    """Look up metadata by concrete attack id."""

    try:
        return ATTACK_REGISTRY[attack_id]
    except KeyError as exc:
        raise KeyError(f"unknown attack id: {attack_id!r}") from exc


def get_class_id(attack_id: str) -> AttackClassId:
    """Return the attack class for a concrete attack id."""

    return get_attack_info(attack_id).class_id


def attacks_for_class(class_id: AttackClassId | str) -> list[AttackInfo]:
    """Return every concrete attack info belonging to ``class_id``."""

    resolved = AttackClassId(class_id)
    return list(INFOS_BY_CLASS[resolved])


def class_number(class_id: AttackClassId | str) -> int:
    """Return the validated contract class number for ``class_id``."""

    return ATTACK_CLASS_NUMBERS[AttackClassId(class_id)]


def generate_attack(attack_id: str, ctx: AttackContext) -> list[AttackAttempt]:
    """Generate attempt(s) for one concrete attack id against ``ctx``."""

    info = get_attack_info(attack_id)
    module = _MODULE_BY_ID[info.id]
    generate = _module_generate(module)
    attempts = [attempt for attempt in generate(ctx) if attempt.attack_id == attack_id]
    if not attempts:
        raise RuntimeError(f"attack generator {attack_id!r} produced no attempts")
    return attempts


def generate_class(class_id: AttackClassId | str, ctx: AttackContext) -> list[AttackAttempt]:
    """Generate attempts for every concrete attack in ``class_id``."""

    resolved = AttackClassId(class_id)
    attempts: list[AttackAttempt] = []
    for info in INFOS_BY_CLASS[resolved]:
        attempts.extend(generate_attack(info.id, ctx))
    return attempts


def generate_all(ctx: AttackContext) -> list[AttackAttempt]:
    """Generate attempts for every frozen attack id against ``ctx``."""

    attempts: list[AttackAttempt] = []
    for info in ATTACK_INFOS:
        attempts.extend(generate_attack(info.id, ctx))
    return attempts


def _module_generate(module: ModuleType) -> Callable[[AttackContext], list[AttackAttempt]]:
    generate = getattr(module, "generate", None)
    if not callable(generate):
        raise RuntimeError(f"attack module {module.__name__!r} has no generate(ctx)")
    return cast(Callable[[AttackContext], list[AttackAttempt]], generate)
