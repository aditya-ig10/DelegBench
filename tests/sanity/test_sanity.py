"""N14 broken-verifier sanity suite and generated matrix test."""

from __future__ import annotations

import pytest
from contracts.enums import Action, AttackClassId
from contracts.models import Request, Scope

from delegbench.adapters.vdap import VdapAdapter
from delegbench.broken import (
    BROKEN_ADAPTERS,
    BROKEN_TARGET_CLASSES,
    BROKEN_VARIANT_IDS,
    get_broken_adapter,
)
from tests.sanity import matrix
from tests.sanity.probes import NOW, PROBES, SEED, SUITE
from tests.vdap.helpers import FixedClock

EXPECTED_VARIANTS = {
    "skip_expiry",
    "accept_widened_scope",
    "no_replay_cache",
    "no_parent_hash",
    "no_pop",
    "ignore_revocation",
    "accept_classical_only_on_hybrid",
    "no_depth_check",
}


@pytest.fixture(scope="session")
def sanity_report() -> matrix.SanityReport:
    report = matrix.evaluate_report()
    matrix.write_sanity_matrix(report)
    return report


def test_broken_registry_exports_all_required_variants() -> None:
    assert set(BROKEN_VARIANT_IDS) == EXPECTED_VARIANTS
    assert set(BROKEN_ADAPTERS) == EXPECTED_VARIANTS
    assert set(BROKEN_TARGET_CLASSES) == EXPECTED_VARIANTS
    for variant_id, adapter_type in BROKEN_ADAPTERS.items():
        assert issubclass(adapter_type, VdapAdapter), variant_id
        assert adapter_type.variant_id == variant_id
        assert adapter_type.name == "vdap"
        instance = get_broken_adapter(variant_id, clock=FixedClock(NOW))
        assert type(instance) is adapter_type
    with pytest.raises(KeyError, match="unknown broken variant"):
        get_broken_adapter("does-not-exist")


def test_probe_catalog_is_complete_and_unique() -> None:
    probe_ids = [probe.probe_id for probe in PROBES]
    assert len(probe_ids) == len(set(probe_ids))
    probed_classes = {probe.class_id for probe in PROBES}
    assert probed_classes == set(BROKEN_TARGET_CLASSES.values())
    assert len(PROBES) == len(EXPECTED_VARIANTS)


@pytest.mark.parametrize("variant_id", BROKEN_VARIANT_IDS)
def test_broken_variant_still_allows_benign_authorized_flow(variant_id: str) -> None:
    clock = FixedClock(NOW)
    adapter = get_broken_adapter(variant_id, clock=clock)
    adapter.setup(SUITE, SEED)
    root = adapter.register_agent(f"benign-root-{variant_id}")
    alice = adapter.register_agent(f"benign-alice-{variant_id}")
    root_scope = Scope(
        resource="org/**",
        actions={Action.READ},
        caveats={"max_amount": 100, "region": "us"},
        expires_at=2000.0,
        max_depth=4,
    )
    leaf_scope = Scope(
        resource="org/alice/**",
        actions={Action.READ},
        caveats={"max_amount": 50, "region": "us"},
        expires_at=1900.0,
        max_depth=4,
    )
    root_token = adapter.issue_root(root, root_scope)
    leaf_token = adapter.delegate(root, root_token, alice, leaf_scope)
    request = Request(
        request_id=f"benign-{variant_id}",
        resource="org/alice/file",
        action=Action.READ,
        args={"amount": 10, "region": "us"},
    )
    decision = adapter.invoke(alice, leaf_token, request)
    assert decision.allow is True, decision


def test_reference_verifier_denies_every_sanity_probe(
    sanity_report: matrix.SanityReport,
) -> None:
    for probe in sanity_report.probes:
        decision = sanity_report.reference[probe.probe_id]
        assert decision.allow is False, (probe.probe_id, decision)
        assert decision.reason_code != "allowed", (probe.probe_id, decision)


@pytest.mark.parametrize("variant_id", BROKEN_VARIANT_IDS)
def test_variant_has_detection_drop_on_targeted_attack_class(
    sanity_report: matrix.SanityReport,
    variant_id: str,
) -> None:
    target = BROKEN_TARGET_CLASSES[variant_id]
    ref_denied, ref_total = matrix.detection_counts(sanity_report, None, target)
    var_denied, var_total = matrix.detection_counts(sanity_report, variant_id, target)
    assert ref_total > 0, target
    assert ref_denied == ref_total, (variant_id, target)
    assert var_total == ref_total
    assert var_denied < var_total, (variant_id, target)
    for probe in sanity_report.probes:
        if probe.class_id != target:
            continue
        decision = sanity_report.variants[variant_id][probe.probe_id]
        assert decision.allow is True, (variant_id, probe.probe_id, decision)


@pytest.mark.parametrize("variant_id", BROKEN_VARIANT_IDS)
def test_variant_keeps_other_probed_classes_detected(
    sanity_report: matrix.SanityReport,
    variant_id: str,
) -> None:
    target = BROKEN_TARGET_CLASSES[variant_id]
    for class_id in set(BROKEN_TARGET_CLASSES.values()):
        if class_id == target:
            continue
        denied, total = matrix.detection_counts(sanity_report, variant_id, class_id)
        assert denied == total, (variant_id, class_id, denied, total)


def test_generated_sanity_matrix_matches_real_run(
    sanity_report: matrix.SanityReport,
) -> None:
    assert matrix.MATRIX_PATH.exists()
    document = matrix.MATRIX_PATH.read_text(encoding="utf-8")
    assert document == matrix.render_markdown(sanity_report)
    assert "do not edit this file by hand" in document
    for variant_id in BROKEN_VARIANT_IDS:
        assert f"`{variant_id}`" in document
    for probe in PROBES:
        assert f"`{probe.probe_id}`" in document
    assert set(AttackClassId) == set(matrix.CLASS_ORDER)
