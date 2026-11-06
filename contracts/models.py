"""Core contracts for DelegBench: scope, adapter I/O, events, decisions and runs."""

from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, JsonValue, model_validator

from contracts.enums import (
    ATTACK_CLASS_NUMBERS,
    Action,
    AttackClassId,
    Capability,
    DecisionValue,
    EventType,
    OracleLabel,
    Outcome,
    RunStatus,
    WorkloadPreset,
)


class ContractModel(BaseModel):
    """Strict base model: unknown fields are rejected everywhere."""

    model_config = ConfigDict(extra="forbid")


CaveatValue = int | float | str | bool


class Scope(ContractModel):
    """Authorization scope: hierarchical/glob resource, actions, caveats, expiry, depth cap."""

    resource: str
    actions: set[Action]
    caveats: dict[str, CaveatValue] = Field(default_factory=dict)
    expires_at: float | None = None
    max_depth: int | None = Field(default=None, ge=0)


class Request(ContractModel):
    """A capability invocation request submitted to a gateway."""

    request_id: str
    resource: str
    action: Action
    args: dict[str, JsonValue] = Field(default_factory=dict)
    audience: str | None = None


class AgentHandle(ContractModel):
    """Opaque simulated agent identity passed to adapter operations."""

    agent_id: str


class Token(ContractModel):
    """Generic adapter token envelope. Protocol specifics live in `payload`."""

    system: str
    suite: str | None = None
    token_id: str | None = None
    chain_depth: int = Field(default=0, ge=0)
    link_bytes: list[int] = Field(default_factory=list)
    payload: dict[str, JsonValue] = Field(default_factory=dict)


class Decision(ContractModel):
    """Gateway verdict returned by `Adapter.invoke`."""

    allow: bool
    reason_code: str
    trace: list[str]


class Event(ContractModel):
    """One line of `events.ndjson` and one SSE data frame."""

    run_id: str
    seq: int = Field(ge=0)
    t_sim: float
    t_wall_ns: int = Field(ge=0)
    type: EventType
    actor: str
    payload: dict[str, JsonValue] = Field(default_factory=dict)


class DecisionRecord(ContractModel):
    """One evaluated request, the atom of metrics, decisions files and attack scoring."""

    request_id: str
    system: str
    suite: str
    attack_id: str | None = None
    oracle_label: OracleLabel
    decision: DecisionValue
    reason_code: str
    latency_ns: int = Field(ge=0)
    token_bytes: int = Field(ge=0)
    chain_depth: int = Field(ge=0)
    link_bytes: list[int] = Field(default_factory=list)
    run_id: str | None = None
    seed: int | None = None
    workload_case: str | None = None
    strategy: str | None = None
    budget_queries: int | None = Field(default=None, ge=0)


def map_outcome(oracle_label: OracleLabel, decision: DecisionValue) -> Outcome:
    """Map (oracle label, gateway decision) to the benchmark confusion matrix.

    unauthorized + deny = TP (attack blocked)
    unauthorized + allow = FN (attack succeeded)
    authorized + deny = FP (false denial)
    authorized + allow = TN
    `na` decisions are excluded from the matrix.
    """

    if decision == DecisionValue.NA:
        return Outcome.NA
    if oracle_label == OracleLabel.UNAUTHORIZED:
        return Outcome.TP if decision == DecisionValue.DENY else Outcome.FN
    return Outcome.TN if decision == DecisionValue.ALLOW else Outcome.FP


def attack_succeeded(oracle_label: OracleLabel, decision: DecisionValue) -> bool:
    """An attack succeeds only when the oracle says unauthorized and the gateway allows."""

    return oracle_label == OracleLabel.UNAUTHORIZED and decision == DecisionValue.ALLOW


class AttackInfo(ContractModel):
    """Metadata for one concrete attack id, grouped into one of the 15 attack classes."""

    id: str
    class_id: AttackClassId
    class_number: int = Field(ge=1, le=15)
    description: str
    required_defense_cap: Capability
    applicable_to: list[str] = Field(default_factory=lambda: ["*"])
    expected_secure_outcome: Literal["deny"] = "deny"
    post_freeze: bool = False

    @model_validator(mode="after")
    def _class_number_matches(self) -> Self:
        expected = ATTACK_CLASS_NUMBERS[self.class_id]
        if self.class_number != expected:
            raise ValueError(
                f"class_number {self.class_number} does not match {self.class_id} "
                f"(expected {expected})"
            )
        return self


class AttackAttempt(ContractModel):
    """A mutated or crafted token plus the request it is replayed against."""

    attempt_id: str
    attack_id: str
    system: str
    suite: str | None = None
    request: Request
    token_b64: str
    original_token_b64: str | None = None
    description: str | None = None
    metadata: dict[str, JsonValue] = Field(default_factory=dict)


class AttackToggles(ContractModel):
    """Which attacks a run executes, including adaptive search budgets."""

    mode: Literal["all", "selected", "none"] = "all"
    selected: list[str] = Field(default_factory=list)
    include_adaptive: bool = False
    adaptive_budgets: list[int] = Field(default_factory=lambda: [10, 100, 1000, 10000])
    include_post_freeze: bool = False


class RunConfig(ContractModel):
    """Complete, reproducible configuration for one harness run."""

    systems: list[str] = Field(min_length=1)
    suites: list[str] = Field(min_length=1)
    workload_preset: WorkloadPreset = WorkloadPreset.STANDARD
    depth: int = Field(default=4, ge=1, le=16)
    fan_out: int = Field(default=3, ge=1, le=10)
    seed: int = 0
    n_seeds: int = Field(default=5, ge=1)
    narrowing_strategy: Literal["uniform", "skewed", "adversarially_tight"] = "uniform"
    attack_toggles: AttackToggles = Field(default_factory=AttackToggles)


class RunInfo(ContractModel):
    """Run index record returned by the runs API."""

    run_id: str
    config: RunConfig
    status: RunStatus
    created_at: str
    started_at: str | None = None
    finished_at: str | None = None
    progress: float = Field(default=0.0, ge=0.0, le=1.0)
    git_commit: str | None = None
    error: str | None = None
    demo_seed: bool = False
    simulated: Literal[True] = True
