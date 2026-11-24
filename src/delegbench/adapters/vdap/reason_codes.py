"""Reason codes emitted by the VDAP gateway verification pipeline (section 7)."""

from __future__ import annotations

from typing import Final

ALLOWED: Final[str] = "allowed"
NOT_SETUP: Final[str] = "not_setup"
MALFORMED_TOKEN: Final[str] = "malformed_token"
SUITE_NOT_ALLOWED: Final[str] = "suite_not_allowed"
IDENTITY_INVALID: Final[str] = "identity_invalid"
CHAIN_BINDING_FAILED: Final[str] = "chain_binding_failed"
ATTENUATION_FAILED: Final[str] = "attenuation_failed"
TEMPORAL_INVALID: Final[str] = "temporal_invalid"
POP_INVALID: Final[str] = "pop_invalid"
PROOF_STALE: Final[str] = "proof_stale"
REPLAY_DETECTED: Final[str] = "replay_detected"
REVOKED: Final[str] = "revoked"
AUDIENCE_MISMATCH: Final[str] = "audience_mismatch"
OUT_OF_SCOPE: Final[str] = "out_of_scope"

REASON_CODES: Final[frozenset[str]] = frozenset(
    {
        ALLOWED,
        NOT_SETUP,
        MALFORMED_TOKEN,
        SUITE_NOT_ALLOWED,
        IDENTITY_INVALID,
        CHAIN_BINDING_FAILED,
        ATTENUATION_FAILED,
        TEMPORAL_INVALID,
        POP_INVALID,
        PROOF_STALE,
        REPLAY_DETECTED,
        REVOKED,
        AUDIENCE_MISMATCH,
        OUT_OF_SCOPE,
    }
)

__all__ = [
    "ALLOWED",
    "ATTENUATION_FAILED",
    "AUDIENCE_MISMATCH",
    "CHAIN_BINDING_FAILED",
    "IDENTITY_INVALID",
    "MALFORMED_TOKEN",
    "NOT_SETUP",
    "OUT_OF_SCOPE",
    "POP_INVALID",
    "PROOF_STALE",
    "REASON_CODES",
    "REPLAY_DETECTED",
    "REVOKED",
    "SUITE_NOT_ALLOWED",
    "TEMPORAL_INVALID",
]
