"""Results bundle contracts: metrics, summary, provenance, environment and bundle files."""

from typing import Literal, Self

from pydantic import Field, model_validator

from contracts.enums import AttackClassId, Capability
from contracts.models import AttackInfo, ContractModel, RunConfig


class RateEstimate(ContractModel):
    """A rate with counts and an interval. `rate=None` means N/A (not applicable).

    For detection: `successes` = TP (unauthorized request denied), `trials` = attacks.
    For false denial: `successes` = FP (authorized request denied), `trials` = benign requests.
    """

    successes: int = Field(ge=0)
    trials: int = Field(ge=0)
    rate: float | None = Field(default=None, ge=0.0, le=1.0)
    ci_low: float | None = Field(default=None, ge=0.0, le=1.0)
    ci_high: float | None = Field(default=None, ge=0.0, le=1.0)
    ci_method: Literal["wilson", "bootstrap", "none"] | None = None

    @model_validator(mode="after")
    def _check(self) -> Self:
        if self.successes > self.trials:
            raise ValueError("successes cannot exceed trials")
        if self.ci_low is not None and self.ci_high is not None and self.ci_low > self.ci_high:
            raise ValueError("ci_low cannot exceed ci_high")
        return self


class AttackDetectionMetric(ContractModel):
    attack_id: str
    class_id: AttackClassId
    required_defense_cap: Capability
    cap_claimed: bool
    all_attacks: RateEstimate
    in_scope: RateEstimate | None = None


class EdgeCaseFalseDenial(ContractModel):
    workload_case: str
    false_denial: RateEstimate


class LatencyByDepth(ContractModel):
    suite: str
    depth: int = Field(ge=0)
    n: int = Field(ge=0)
    p50_ns: float = Field(ge=0)
    p95_ns: float = Field(ge=0)
    p99_ns: float = Field(ge=0)
    p99_ci_low_ns: float | None = Field(default=None, ge=0)
    p99_ci_high_ns: float | None = Field(default=None, ge=0)


class TokenBytesByDepth(ContractModel):
    suite: str
    depth: int = Field(ge=0)
    n: int = Field(ge=0)
    mean_bytes: float = Field(ge=0)
    p50_bytes: float = Field(ge=0)
    p99_bytes: float = Field(ge=0)
    per_hop_delta_bytes: float | None = None


class RevocationMetric(ContractModel):
    events: int = Field(ge=0)
    observed: int = Field(ge=0)
    propagation_p50_s: float | None = Field(default=None, ge=0)
    propagation_p99_s: float | None = Field(default=None, ge=0)


class AuditCompleteness(ContractModel):
    complete: bool
    reconstructable_chains: int = Field(ge=0)
    total_chains: int = Field(ge=0)
    ratio: float = Field(ge=0.0, le=1.0)


class AdaptiveStrategyBreakdown(ContractModel):
    strategy: str
    attempts: int = Field(ge=0)
    success: RateEstimate


class AdaptiveCurvePoint(ContractModel):
    queries: int = Field(ge=1)
    attempts: int = Field(ge=0)
    success: RateEstimate
    strategy_breakdown: list[AdaptiveStrategyBreakdown] = Field(default_factory=list)


class AdaptiveCurve(ContractModel):
    system: str
    suite: str | None = None
    points: list[AdaptiveCurvePoint] = Field(default_factory=list)


class SystemResult(ContractModel):
    system: str
    version: str
    reimplementation: bool
    capabilities: list[Capability]
    detection_all: RateEstimate
    detection_in_scope: RateEstimate | None = None
    by_attack: list[AttackDetectionMetric] = Field(default_factory=list)
    false_denial: RateEstimate
    false_denial_by_case: list[EdgeCaseFalseDenial] = Field(default_factory=list)
    latency_by_depth: list[LatencyByDepth] = Field(default_factory=list)
    token_bytes_by_depth: list[TokenBytesByDepth] = Field(default_factory=list)
    revocation: RevocationMetric
    audit: AuditCompleteness


class Provenance(ContractModel):
    """Data provenance footer fields consumed by the UI and paper exports."""

    run_id: str
    seeds: list[int]
    n_decisions: int = Field(ge=0)
    git_commit: str | None = None
    demo_seed: bool = False
    simulated: Literal[True] = True
    generated_at: str


class ResultsSummary(ContractModel):
    """Contents of `results/<run_id>/summary.json` and GET /runs/{id}/summary."""

    schema_version: Literal[1] = 1
    run_id: str
    generated_at: str
    config: RunConfig
    seeds: list[int]
    systems: list[SystemResult]
    adaptive: list[AdaptiveCurve] = Field(default_factory=list)
    attacks: list[AttackInfo] = Field(default_factory=list)
    provenance: Provenance


class HardwareInfo(ContractModel):
    cpu: str | None = None
    physical_cores: int | None = Field(default=None, ge=0)
    logical_cores: int | None = Field(default=None, ge=0)
    memory_bytes: int | None = Field(default=None, ge=0)
    machine: str | None = None
    platform: str | None = None


class EnvInfo(ContractModel):
    """Contents of `results/<run_id>/env.json` and GET /env."""

    schema_version: Literal[1] = 1
    timestamp: str
    os: str
    os_release: str | None = None
    python_version: str
    python_implementation: str
    platform_arch: str
    hardware: HardwareInfo
    libraries: dict[str, str] = Field(default_factory=dict)
    pqc_backend: str | None = None
    liboqs_version: str | None = None
    sig_mechanisms: list[str] = Field(default_factory=list)
    kem_mechanisms: list[str] = Field(default_factory=list)
    git_commit: str | None = None
    git_dirty: bool | None = None
    seeds: list[int] = Field(default_factory=list)
    pqc_suites: list[str] = Field(default_factory=list)
    profile: Literal["host", "edge"] = "host"
    simulated: Literal[True] = True


class BundleFile(ContractModel):
    path: str
    format: Literal["json", "ndjson", "parquet"]
    size_bytes: int = Field(ge=0)
    sha256: str | None = None


class ResultsBundleManifest(ContractModel):
    """Optional `bundle.json` listing the files in a results bundle directory."""

    schema_version: Literal[1] = 1
    run_id: str
    files: list[BundleFile]
