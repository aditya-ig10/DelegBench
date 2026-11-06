"""Contract version and shared enumerations for DelegBench (N01)."""

from enum import StrEnum
from typing import Final

CONTRACT_VERSION: Final = "1.0.0"
SCHEMA_VERSION: Final = 1


class Capability(StrEnum):
    ATTENUATION = "attenuation"
    CHAIN_BINDING = "chain_binding"
    POP = "proof_of_possession"
    REPLAY_PROTECTION = "replay_protection"
    REVOCATION = "revocation"
    PQC = "pqc"
    OFFLINE_VERIFY = "offline_verify"
    AGGREGATE_POLICY = "aggregate_policy"
    DOWNGRADE_PROTECTION = "downgrade_protection"


class Action(StrEnum):
    READ = "read"
    WRITE = "write"
    DELETE = "delete"
    INVOKE = "invoke"


class OracleLabel(StrEnum):
    AUTHORIZED = "authorized"
    UNAUTHORIZED = "unauthorized"


class DecisionValue(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    NA = "na"


class Outcome(StrEnum):
    TP = "TP"
    FN = "FN"
    FP = "FP"
    TN = "TN"
    NA = "NA"


class EventType(StrEnum):
    TOKEN_ISSUED = "token_issued"
    DELEGATED = "delegated"
    INVOKE = "invoke"
    DECISION = "decision"
    REVOKED = "revoked"
    ATTACK_ATTEMPT = "attack_attempt"
    ALERT = "alert"
    RUN_STARTED = "run_started"
    RUN_FINISHED = "run_finished"


class RunStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class WorkloadPreset(StrEnum):
    QUICK = "quick"
    STANDARD = "standard"
    FULL = "full"
    CUSTOM = "custom"


class AttackClassId(StrEnum):
    SCOPE_WIDENING = "scope_widening"
    CAVEAT_STRIPPING = "caveat_stripping"
    FORGED_SIGNATURE = "forged_signature"
    REPLAY = "replay"
    CHAIN_SPLICING = "chain_splicing"
    LINK_REORDERING = "link_reordering"
    CONFUSED_DEPUTY = "confused_deputy"
    USE_AFTER_REVOKE = "use_after_revoke"
    DEPTH_ABUSE = "depth_abuse"
    STOLEN_TOKEN_NO_KEY = "stolen_token_no_key"
    EXPIRY_EDGE = "expiry_edge"
    TOCTOU = "toctou"
    SUITE_DOWNGRADE = "suite_downgrade"
    CROSS_LAYER_MCP_TO_A2A = "cross_layer_mcp_to_a2a"
    SEMANTIC_FRAGMENTATION = "semantic_fragmentation"


ATTACK_CLASS_NUMBERS: Final[dict[AttackClassId, int]] = {
    AttackClassId.SCOPE_WIDENING: 1,
    AttackClassId.CAVEAT_STRIPPING: 2,
    AttackClassId.FORGED_SIGNATURE: 3,
    AttackClassId.REPLAY: 4,
    AttackClassId.CHAIN_SPLICING: 5,
    AttackClassId.LINK_REORDERING: 6,
    AttackClassId.CONFUSED_DEPUTY: 7,
    AttackClassId.USE_AFTER_REVOKE: 8,
    AttackClassId.DEPTH_ABUSE: 9,
    AttackClassId.STOLEN_TOKEN_NO_KEY: 10,
    AttackClassId.EXPIRY_EDGE: 11,
    AttackClassId.TOCTOU: 12,
    AttackClassId.SUITE_DOWNGRADE: 13,
    AttackClassId.CROSS_LAYER_MCP_TO_A2A: 14,
    AttackClassId.SEMANTIC_FRAGMENTATION: 15,
}
