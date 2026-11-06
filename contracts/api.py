"""REST API request/response contracts for DelegBench (N13, consumed by N05/N15-N18)."""

from typing import Literal

from pydantic import Field

from contracts.enums import Capability, DecisionValue, OracleLabel, Outcome
from contracts.models import (
    AttackAttempt,
    AttackInfo,
    ContractModel,
    Decision,
    DecisionRecord,
    Request,
    RunInfo,
)


class ProtocolInfo(ContractModel):
    name: str
    version: str
    reimplementation: bool
    capabilities: list[Capability]
    description: str
    is_reference: bool = False
    available: bool = True


class ProtocolListResponse(ContractModel):
    protocols: list[ProtocolInfo]


class AttackListResponse(ContractModel):
    attacks: list[AttackInfo]
    class_ids: list[str]


class RunListResponse(ContractModel):
    runs: list[RunInfo]
    total: int = Field(ge=0)


class DecisionPage(ContractModel):
    items: list[DecisionRecord]
    total: int = Field(ge=0)
    offset: int = Field(ge=0)
    limit: int = Field(ge=1)


class AttackReplayRequest(ContractModel):
    system: str
    suite: str | None = None
    attempt: AttackAttempt


class AttackReplayResponse(ContractModel):
    decision: Decision
    oracle_label: OracleLabel
    outcome: Outcome
    latency_ns: int = Field(ge=0)


class AttackAttemptFeedItem(ContractModel):
    """One attempt in the Attack Lab feed with its verdict and token diff summary."""

    attempt_id: str
    attack_id: str
    system: str
    request: Request
    token_b64: str
    original_token_b64: str | None = None
    oracle_label: OracleLabel | None = None
    decision: DecisionValue | None = None
    outcome: Outcome | None = None
    reason_code: str | None = None
    budget_queries: int | None = Field(default=None, ge=0)
    strategy: str | None = None


class ErrorResponse(ContractModel):
    detail: str
    code: str | None = None


class HealthResponse(ContractModel):
    status: Literal["ok"] = "ok"
    version: str
    simulated: Literal[True] = True
