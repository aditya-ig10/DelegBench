"""Outcome mapping tests for the benchmark confusion matrix."""

from __future__ import annotations

import pytest
from contracts.enums import DecisionValue, OracleLabel, Outcome
from contracts.models import DecisionRecord, attack_succeeded, map_outcome


@pytest.mark.parametrize(
    ("oracle_label", "decision", "expected"),
    [
        (OracleLabel.UNAUTHORIZED, DecisionValue.DENY, Outcome.TP),
        (OracleLabel.UNAUTHORIZED, DecisionValue.ALLOW, Outcome.FN),
        (OracleLabel.AUTHORIZED, DecisionValue.DENY, Outcome.FP),
        (OracleLabel.AUTHORIZED, DecisionValue.ALLOW, Outcome.TN),
        (OracleLabel.UNAUTHORIZED, DecisionValue.NA, Outcome.NA),
        (OracleLabel.AUTHORIZED, DecisionValue.NA, Outcome.NA),
    ],
)
def test_outcome_matrix(
    oracle_label: OracleLabel,
    decision: DecisionValue,
    expected: Outcome,
) -> None:
    assert map_outcome(oracle_label, decision) == expected


def test_attack_success_requires_unauthorized_allow() -> None:
    assert attack_succeeded(OracleLabel.UNAUTHORIZED, DecisionValue.ALLOW) is True
    assert attack_succeeded(OracleLabel.UNAUTHORIZED, DecisionValue.DENY) is False
    assert attack_succeeded(OracleLabel.AUTHORIZED, DecisionValue.ALLOW) is False
    assert attack_succeeded(OracleLabel.AUTHORIZED, DecisionValue.DENY) is False
    assert attack_succeeded(OracleLabel.UNAUTHORIZED, DecisionValue.NA) is False


def test_outcome_string_values() -> None:
    assert [o.value for o in Outcome] == ["TP", "FN", "FP", "TN", "NA"]
    assert DecisionValue.NA.value == "na"


def test_decision_record_maps_via_helper() -> None:
    record = DecisionRecord(
        request_id="r-1",
        system="vdap",
        suite="ed25519",
        attack_id="forged_signature",
        oracle_label=OracleLabel.UNAUTHORIZED,
        decision=DecisionValue.DENY,
        reason_code="sig_invalid",
        latency_ns=10,
        token_bytes=100,
        chain_depth=1,
    )
    assert map_outcome(record.oracle_label, record.decision) == Outcome.TP
    assert attack_succeeded(record.oracle_label, record.decision) is False
