"""Frozen attack suite for DelegBench (N10).

Import from this package to enumerate attack metadata and generate
:class:`~contracts.models.AttackAttempt` objects:

    from delegbench.attacks import AttackContext, generate_all, ATTACK_INFOS

Attack modules use only the frozen Adapter ABC, ``serialize``/``deserialize``
and the independent oracle.  They never inspect any protocol adapter source.
Post-freeze additions live under ``delegbench.attacks.post_freeze`` and are
reported separately.
"""

from .context import (
    HOLDER_AGENT_KEY,
    ORACLE_CONTEXT_KEY,
    AttackContext,
    OracleContext,
    holder_id_for_attempt,
    link_to_json,
    oracle_authorized_for_attempt,
    oracle_context_from_metadata,
    oracle_context_to_metadata,
    oracle_label_for_attempt,
    scope_to_json,
)
from .registry import (
    ALL_ATTACK_IDS,
    ATTACK_INFOS,
    ATTACK_REGISTRY,
    INFOS_BY_CLASS,
    all_infos,
    attack_ids,
    attacks_for_class,
    class_ids,
    class_number,
    generate_all,
    generate_attack,
    generate_class,
    get_attack_info,
    get_class_id,
)

__all__ = [
    "ALL_ATTACK_IDS",
    "ATTACK_INFOS",
    "ATTACK_REGISTRY",
    "HOLDER_AGENT_KEY",
    "INFOS_BY_CLASS",
    "ORACLE_CONTEXT_KEY",
    "AttackContext",
    "OracleContext",
    "all_infos",
    "attack_ids",
    "attacks_for_class",
    "class_ids",
    "class_number",
    "generate_all",
    "generate_attack",
    "generate_class",
    "get_attack_info",
    "get_class_id",
    "holder_id_for_attempt",
    "link_to_json",
    "oracle_authorized_for_attempt",
    "oracle_context_from_metadata",
    "oracle_context_to_metadata",
    "oracle_label_for_attempt",
    "scope_to_json",
]
