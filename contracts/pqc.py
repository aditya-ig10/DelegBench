"""Post-quantum cryptography contracts: suite metadata, benchmarks and lab demos."""

from typing import Literal

from pydantic import Field

from contracts.models import ContractModel
from contracts.results import EnvInfo


class PqcSuiteInfo(ContractModel):
    suite_id: str
    name: str
    components: list[str]
    purpose: str
    classical: bool
    pq: bool
    hybrid: bool
    standard: list[str] = Field(default_factory=list)
    security_level: str | None = None
    notes: str | None = None
    pk_bytes: int | None = Field(default=None, ge=0)
    sk_bytes: int | None = Field(default=None, ge=0)
    sig_bytes: int | None = Field(default=None, ge=0)
    available: bool = True


class PqcSuitesResponse(ContractModel):
    suites: list[PqcSuiteInfo]
    backend: str
    liboqs_version: str | None = None
    available: bool = True


class TimingStats(ContractModel):
    median_ns: float = Field(ge=0)
    p99_ns: float = Field(ge=0)
    mean_ns: float | None = Field(default=None, ge=0)
    iterations: int = Field(ge=1)


class KeySizes(ContractModel):
    pk_bytes: int = Field(ge=0)
    sk_bytes: int = Field(ge=0)
    sig_bytes: int = Field(ge=0)


class PqcSuiteTimings(ContractModel):
    keygen: TimingStats
    sign: TimingStats
    verify: TimingStats


class PqcDepthMeasurement(ContractModel):
    depth: int = Field(ge=1, le=16)
    token_bytes: int = Field(ge=0)
    per_hop_delta_bytes: int | None = None
    verify_p50_ns: float = Field(ge=0)
    verify_p99_ns: float = Field(ge=0)
    n: int = Field(ge=0)


class PqcSuiteBenchmark(ContractModel):
    suite_id: str
    sizes: KeySizes
    timings: PqcSuiteTimings
    token_growth_by_depth: list[PqcDepthMeasurement] = Field(default_factory=list)
    verifications_per_second: float = Field(ge=0)


class KemSizes(ContractModel):
    pk_bytes: int = Field(ge=0)
    ciphertext_bytes: int = Field(ge=0)
    shared_secret_bytes: int = Field(ge=0)


class KemBenchmark(ContractModel):
    name: str
    components: list[str]
    sizes: KemSizes
    encapsulate: TimingStats
    decapsulate: TimingStats
    seal: TimingStats | None = None
    open: TimingStats | None = None


class PqcBenchmarkRequest(ContractModel):
    suites: list[str] | None = None
    iterations: int = Field(default=1000, ge=1)
    warmup: int = Field(default=50, ge=0)
    max_depth: int = Field(default=16, ge=1, le=16)
    seed: int = 0
    profile: Literal["host", "edge"] = "host"


class PqcBenchmarkResult(ContractModel):
    schema_version: Literal[1] = 1
    benchmark_id: str
    generated_at: str
    request: PqcBenchmarkRequest
    suites: list[PqcSuiteBenchmark]
    kem: KemBenchmark | None = None
    env: EnvInfo


class PqcKeygenRequest(ContractModel):
    suite_id: str


class PqcComponentKey(ContractModel):
    algorithm: str
    public_key_b64: str
    public_key_bytes: int = Field(ge=0)


class PqcKeygenResponse(ContractModel):
    key_id: str
    suite_id: str
    public_key_b64: str
    public_key_bytes: int = Field(ge=0)
    components: list[PqcComponentKey] = Field(default_factory=list)


class PqcSignRequest(ContractModel):
    key_id: str
    payload_b64: str
    domain_tag: str = "DELEGBENCH/v1/delegation-link"


class SignatureComponent(ContractModel):
    algorithm: str
    signature_b64: str
    signature_bytes: int = Field(ge=0)
    public_key_b64: str | None = None


class PqcSignResponse(ContractModel):
    suite_id: str
    domain_tag: str
    signed_message_b64: str
    signature_b64: str
    signature_bytes: int = Field(ge=0)
    components: list[SignatureComponent] = Field(default_factory=list)


class KemSealRequest(ContractModel):
    plaintext_b64: str
    aad_b64: str | None = None


class KemSealResponse(ContractModel):
    blob_b64: str
    blob_bytes: int = Field(ge=0)
    x25519_share_bytes: int = Field(ge=0)
    mlkem_ciphertext_bytes: int = Field(ge=0)
    aead_ciphertext_bytes: int = Field(ge=0)
    components: list[str] = Field(default_factory=list)
