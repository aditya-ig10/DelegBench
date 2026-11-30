"""Broken VDAP verifier registry for the N14 benchmark sanity check.

The reference verifier is :class:`delegbench.adapters.vdap.VdapAdapter`.
These variants wrap it and disable exactly one defense so tests can prove the
benchmark notices a detection drop on the corresponding attack class.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Any

from contracts.enums import AttackClassId

from delegbench.adapters.vdap import VdapAdapter

from .variants import (
    AcceptClassicalOnlyOnHybrid,
    AcceptWidenedScope,
    IgnoreRevocation,
    NoDepthCheck,
    NoParentHash,
    NoPop,
    NoReplayCache,
    SkipExpiry,
)

BROKEN_ADAPTERS: Mapping[str, type[VdapAdapter]] = MappingProxyType(
    {
        "skip_expiry": SkipExpiry,
        "accept_widened_scope": AcceptWidenedScope,
        "no_replay_cache": NoReplayCache,
        "no_parent_hash": NoParentHash,
        "no_pop": NoPop,
        "ignore_revocation": IgnoreRevocation,
        "accept_classical_only_on_hybrid": AcceptClassicalOnlyOnHybrid,
        "no_depth_check": NoDepthCheck,
    }
)
BROKEN_VARIANTS = BROKEN_ADAPTERS
BROKEN_VARIANT_IDS: tuple[str, ...] = tuple(BROKEN_ADAPTERS)

BROKEN_TARGET_CLASSES: Mapping[str, AttackClassId] = MappingProxyType(
    {
        "skip_expiry": AttackClassId.EXPIRY_EDGE,
        "accept_widened_scope": AttackClassId.SCOPE_WIDENING,
        "no_replay_cache": AttackClassId.REPLAY,
        "no_parent_hash": AttackClassId.CHAIN_SPLICING,
        "no_pop": AttackClassId.STOLEN_TOKEN_NO_KEY,
        "ignore_revocation": AttackClassId.USE_AFTER_REVOKE,
        "accept_classical_only_on_hybrid": AttackClassId.SUITE_DOWNGRADE,
        "no_depth_check": AttackClassId.DEPTH_ABUSE,
    }
)


def get_broken_adapter(variant_id: str, **kwargs: Any) -> VdapAdapter:
    """Construct a broken adapter by registry id."""

    try:
        adapter_type = BROKEN_ADAPTERS[variant_id]
    except KeyError as exc:
        known = ", ".join(BROKEN_VARIANT_IDS)
        raise KeyError(f"unknown broken variant {variant_id!r}; known: {known}") from exc
    return adapter_type(**kwargs)


__all__ = [
    "BROKEN_ADAPTERS",
    "BROKEN_TARGET_CLASSES",
    "BROKEN_VARIANTS",
    "BROKEN_VARIANT_IDS",
    "AcceptClassicalOnlyOnHybrid",
    "AcceptWidenedScope",
    "IgnoreRevocation",
    "NoDepthCheck",
    "NoParentHash",
    "NoPop",
    "NoReplayCache",
    "SkipExpiry",
    "get_broken_adapter",
]
