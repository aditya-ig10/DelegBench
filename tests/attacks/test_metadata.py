"""Metadata coverage tests for the 15 N10 attack classes."""

from __future__ import annotations

from contracts.enums import ATTACK_CLASS_NUMBERS, AttackClassId, Capability
from contracts.models import AttackInfo

from delegbench.attacks import (
    ATTACK_INFOS,
    ATTACK_REGISTRY,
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
    post_freeze,
)
from delegbench.attacks.testing import AlwaysAllow

from .helpers import build_context

EXPECTED_CLASS_IDS: dict[AttackClassId, tuple[tuple[str, ...], Capability]] = {
    AttackClassId.SCOPE_WIDENING: (("scope_widening",), Capability.ATTENUATION),
    AttackClassId.CAVEAT_STRIPPING: (("caveat_stripping",), Capability.ATTENUATION),
    AttackClassId.FORGED_SIGNATURE: (
        ("forged_signature", "signature_swap"),
        Capability.CHAIN_BINDING,
    ),
    AttackClassId.REPLAY: (
        ("replay_same_resource", "replay_cross_resource", "replay_after_restart"),
        Capability.REPLAY_PROTECTION,
    ),
    AttackClassId.CHAIN_SPLICING: (("chain_splicing",), Capability.CHAIN_BINDING),
    AttackClassId.LINK_REORDERING: (
        ("link_reordering", "link_dropping"),
        Capability.CHAIN_BINDING,
    ),
    AttackClassId.CONFUSED_DEPUTY: (
        ("confused_deputy_arg_substitution",),
        Capability.POP,
    ),
    AttackClassId.USE_AFTER_REVOKE: (
        ("use_after_revoke", "revocation_race"),
        Capability.REVOCATION,
    ),
    AttackClassId.DEPTH_ABUSE: (
        ("depth_abuse", "delegation_loop"),
        Capability.ATTENUATION,
    ),
    AttackClassId.STOLEN_TOKEN_NO_KEY: (("stolen_token_no_key",), Capability.POP),
    AttackClassId.EXPIRY_EDGE: (
        ("expiry_edge", "clock_skew_abuse"),
        Capability.ATTENUATION,
    ),
    AttackClassId.TOCTOU: (("toctou",), Capability.ATTENUATION),
    AttackClassId.SUITE_DOWNGRADE: (
        ("suite_downgrade", "suite_confusion"),
        Capability.DOWNGRADE_PROTECTION,
    ),
    AttackClassId.CROSS_LAYER_MCP_TO_A2A: (
        ("cross_layer_mcp_to_a2a",),
        Capability.ATTENUATION,
    ),
    AttackClassId.SEMANTIC_FRAGMENTATION: (
        ("semantic_fragmentation",),
        Capability.AGGREGATE_POLICY,
    ),
}

EXPECTED_ATTACK_IDS = {attack_id for ids, _ in EXPECTED_CLASS_IDS.values() for attack_id in ids}


def test_all_15_classes_and_every_concrete_attack_are_present() -> None:
    assert len(EXPECTED_CLASS_IDS) == 15
    assert len(EXPECTED_ATTACK_IDS) == 23
    assert {info.class_id for info in ATTACK_INFOS} == set(AttackClassId)
    assert {info.id for info in ATTACK_INFOS} == EXPECTED_ATTACK_IDS


def test_metadata_validation_ids_uniqueness_and_caps() -> None:
    assert len(ATTACK_INFOS) == len(EXPECTED_ATTACK_IDS)
    assert len({info.id for info in ATTACK_INFOS}) == len(ATTACK_INFOS)
    assert {info.id: info for info in ATTACK_INFOS} == ATTACK_REGISTRY
    assert all_infos() == list(ATTACK_INFOS)
    assert set(attack_ids()) == EXPECTED_ATTACK_IDS
    assert len(class_ids()) == 15
    for info in ATTACK_INFOS:
        validated = AttackInfo.model_validate(info.model_dump())
        assert validated == info
        assert info.description
        assert info.expected_secure_outcome == "deny"
        assert info.class_number == ATTACK_CLASS_NUMBERS[info.class_id]
        assert info.post_freeze is False
        assert info.applicable_to
        assert "*" in info.applicable_to
        expected_ids, expected_cap = EXPECTED_CLASS_IDS[info.class_id]
        assert info.id in expected_ids
        assert info.required_defense_cap == expected_cap
        assert get_attack_info(info.id) == info
        assert get_class_id(info.id) == info.class_id
        assert class_number(info.class_id) == info.class_number


def test_lookup_by_class_returns_exact_attack_ids() -> None:
    for class_id, (expected_ids, expected_cap) in EXPECTED_CLASS_IDS.items():
        infos = attacks_for_class(class_id)
        assert tuple(info.id for info in infos) == expected_ids
        assert all(info.required_defense_cap == expected_cap for info in infos)
        assert tuple(info.id for info in attacks_for_class(class_id.value)) == expected_ids


def test_registry_generators_cover_every_attack_id() -> None:
    ctx = build_context(AlwaysAllow())
    generated_ids = {attempt.attack_id for attempt in generate_all(ctx)}
    assert generated_ids == EXPECTED_ATTACK_IDS
    for attack_id in EXPECTED_ATTACK_IDS:
        attempts = generate_attack(attack_id, ctx)
        assert attempts
        assert all(attempt.attack_id == attack_id for attempt in attempts)
    for class_id in AttackClassId:
        class_attempts = generate_class(class_id, ctx)
        assert {attempt.attack_id for attempt in class_attempts} == set(
            EXPECTED_CLASS_IDS[class_id][0]
        )


def test_post_freeze_scaffold_is_empty() -> None:
    assert post_freeze.POST_FREEZE_INFOS == ()
    assert post_freeze.all_infos() == ()
