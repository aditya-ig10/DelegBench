"""PQC benchmark: per-suite sizes/timings, chain growth and KEM transport."""

from __future__ import annotations

import importlib.metadata
import json
import math
import os
import platform
import statistics
import subprocess
import sys
import time
import uuid
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from contracts.pqc import (
    KemBenchmark,
    PqcBenchmarkRequest,
    PqcBenchmarkResult,
    PqcDepthMeasurement,
    PqcSuiteBenchmark,
    PqcSuiteTimings,
    TimingStats,
)
from contracts.results import EnvInfo, HardwareInfo

from delegbench.pqc import kem
from delegbench.pqc.domain import DEFAULT_DOMAIN_TAG
from delegbench.pqc.liboqs_backend import (
    default_mechanisms,
    enabled_mechanisms,
    oqs_versions,
)
from delegbench.pqc.registry import SUITE_IDS, get_suite
from delegbench.pqc.suites import Suite

SLOW_SUITE_IDS: Final[frozenset[str]] = frozenset({"slhdsa-sha2-128s"})
SIGN_PAYLOAD_BYTES: Final[int] = 128
LINK_PAYLOAD_BYTES: Final[int] = 256
KEM_PLAINTEXT: Final[bytes] = b"delegbench sealed delegation envelope " * 4
KEM_AAD: Final[bytes] = b"DELEGBENCH/v1/kem-aad"


def percentile_nearest_rank(samples: Sequence[int | float], percentile: float) -> float:
    """Nearest-rank percentile (1..100) over non-empty samples."""
    if not samples:
        raise ValueError("percentile requires at least one sample")
    if not 0 < percentile <= 100:
        raise ValueError("percentile must be in (0, 100]")
    ordered = sorted(float(sample) for sample in samples)
    rank = math.ceil(percentile / 100.0 * len(ordered))
    index = min(len(ordered) - 1, max(0, rank - 1))
    return ordered[index]


def timing_stats(samples: Sequence[int]) -> TimingStats:
    """Build contract ``TimingStats`` from nanosecond samples."""
    if not samples:
        raise ValueError("timing_stats requires at least one sample")
    return TimingStats(
        median_ns=float(statistics.median(samples)),
        p99_ns=percentile_nearest_rank(samples, 99.0),
        mean_ns=float(sum(samples)) / len(samples),
        iterations=len(samples),
    )


def _time_callable(func: Callable[[], object], warmup: int, iterations: int) -> list[int]:
    for _ in range(warmup):
        func()
    samples: list[int] = []
    for _ in range(iterations):
        start = time.perf_counter_ns()
        func()
        elapsed = time.perf_counter_ns() - start
        samples.append(max(0, elapsed))
    return samples


def _fixed_payload(label: str, suite_id: str, seed: int, size: int) -> bytes:
    prefix = f"{label}|{suite_id}|{seed}|".encode("ascii")
    if len(prefix) >= size:
        return prefix[:size]
    return prefix + b"0" * (size - len(prefix))


def _effective_iterations(suite_id: str, requested: int, slow_suite_iterations: int) -> int:
    if suite_id in SLOW_SUITE_IDS:
        return max(1, min(requested, slow_suite_iterations))
    return requested


def _effective_warmup(suite_id: str, requested: int) -> int:
    if suite_id in SLOW_SUITE_IDS:
        return min(requested, 1)
    return requested


def _verify_chain(
    suite: Suite,
    links: Sequence[tuple[bytes, bytes, bytes]],
    context: bytes,
) -> bool:
    ok = True
    for public_key, payload, signature in links:
        if not suite.verify(public_key, payload, signature, context):
            ok = False
    return ok


def _verify_rate(
    suite: Suite,
    public_key: bytes,
    payload: bytes,
    signature: bytes,
    context: bytes,
    calls: int,
) -> float:
    start = time.perf_counter_ns()
    for _ in range(calls):
        if not suite.verify(public_key, payload, signature, context):
            raise RuntimeError(f"suite {suite.name} failed to verify a valid signature")
    elapsed_ns = time.perf_counter_ns() - start
    if elapsed_ns <= 0:
        return 0.0
    return calls / (elapsed_ns / 1e9)


def _benchmark_suite(
    suite: Suite,
    request: PqcBenchmarkRequest,
    slow_suite_iterations: int,
    chain_verify_samples: int | None,
) -> PqcSuiteBenchmark:
    ctx = DEFAULT_DOMAIN_TAG
    effective = _effective_iterations(suite.name, request.iterations, slow_suite_iterations)
    warmup = _effective_warmup(suite.name, request.warmup)

    keygen_samples = _time_callable(lambda: suite.keygen(), warmup, effective)
    public_key, secret_key = suite.keygen()
    payload = _fixed_payload("sign", suite.name, request.seed, SIGN_PAYLOAD_BYTES)
    signature = suite.sign(secret_key, payload, ctx)
    if not suite.verify(public_key, payload, signature, ctx):
        raise RuntimeError(f"suite {suite.name} failed round-trip self-check")

    sign_samples = _time_callable(lambda: suite.sign(secret_key, payload, ctx), warmup, effective)
    verify_samples = _time_callable(
        lambda: suite.verify(public_key, payload, signature, ctx),
        warmup,
        effective,
    )

    chain_pk, chain_sk = suite.keygen()
    links: list[tuple[bytes, bytes, bytes]] = []
    for depth in range(1, request.max_depth + 1):
        link_payload = _fixed_payload(
            f"link:{depth}",
            suite.name,
            request.seed,
            LINK_PAYLOAD_BYTES,
        )
        link_signature = suite.sign(chain_sk, link_payload, ctx)
        links.append((chain_pk, link_payload, link_signature))
    if not _verify_chain(suite, links, ctx):
        raise RuntimeError(f"suite {suite.name} failed chain self-check")

    sample_count = (
        chain_verify_samples if chain_verify_samples is not None else max(10, min(effective, 100))
    )
    sample_count = max(1, sample_count)
    depth_measurements: list[PqcDepthMeasurement] = []
    previous_bytes: int | None = None
    for depth in range(1, request.max_depth + 1):
        depth_links = links[:depth]
        _verify_chain(suite, depth_links, ctx)
        depth_samples: list[int] = []
        for _ in range(sample_count):
            start = time.perf_counter_ns()
            verified = _verify_chain(suite, depth_links, ctx)
            elapsed = time.perf_counter_ns() - start
            if not verified:
                raise RuntimeError(f"suite {suite.name} chain verification failed at depth {depth}")
            depth_samples.append(max(0, elapsed))
        token_bytes = sum(
            len(link_payload) + len(link_sig) for _, link_payload, link_sig in depth_links
        )
        per_hop_delta = token_bytes - previous_bytes if previous_bytes is not None else token_bytes
        depth_measurements.append(
            PqcDepthMeasurement(
                depth=depth,
                token_bytes=token_bytes,
                per_hop_delta_bytes=per_hop_delta,
                verify_p50_ns=float(statistics.median(depth_samples)),
                verify_p99_ns=percentile_nearest_rank(depth_samples, 99.0),
                n=len(depth_samples),
            )
        )
        previous_bytes = token_bytes

    rate_calls = max(100, min(effective, 500))
    verifications_per_second = _verify_rate(
        suite,
        public_key,
        payload,
        signature,
        ctx,
        rate_calls,
    )
    return PqcSuiteBenchmark(
        suite_id=suite.name,
        sizes=suite.sizes(),
        timings=PqcSuiteTimings(
            keygen=timing_stats(keygen_samples),
            sign=timing_stats(sign_samples),
            verify=timing_stats(verify_samples),
        ),
        token_growth_by_depth=depth_measurements,
        verifications_per_second=verifications_per_second,
    )


def _benchmark_kem(request: PqcBenchmarkRequest) -> KemBenchmark:
    iterations = request.iterations
    warmup = request.warmup
    public_key, secret_key = kem.generate_keypair()
    shared_key, encapsulation = kem.encapsulate(public_key)
    recovered = kem.decapsulate(secret_key, encapsulation)
    if shared_key != recovered:
        raise RuntimeError("KEM self-check failed: shared secrets differ")
    blob = kem.seal(public_key, KEM_PLAINTEXT, KEM_AAD)
    if kem.open(secret_key, blob, KEM_AAD) != KEM_PLAINTEXT:
        raise RuntimeError("KEM self-check failed: sealed envelope did not open")

    encapsulate_samples = _time_callable(
        lambda: kem.encapsulate(public_key),
        warmup,
        iterations,
    )
    decapsulate_samples = _time_callable(
        lambda: kem.decapsulate(secret_key, encapsulation),
        warmup,
        iterations,
    )
    seal_samples = _time_callable(
        lambda: kem.seal(public_key, KEM_PLAINTEXT, KEM_AAD),
        warmup,
        iterations,
    )
    open_samples = _time_callable(
        lambda: kem.open(secret_key, blob, KEM_AAD),
        warmup,
        iterations,
    )
    return KemBenchmark(
        name="x25519-mlkem768",
        components=list(kem.KEM_COMPONENTS),
        sizes=kem.kem_sizes(),
        encapsulate=timing_stats(encapsulate_samples),
        decapsulate=timing_stats(decapsulate_samples),
        seal=timing_stats(seal_samples),
        open=timing_stats(open_samples),
    )


def _iso_now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _package_version(name: str) -> str:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return "unknown"


def _cpu_name() -> str | None:
    if sys.platform == "darwin":
        try:
            proc = subprocess.run(
                ["sysctl", "-n", "machdep.cpu.brand_string"],
                capture_output=True,
                text=True,
                timeout=2,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return proc.stdout.strip()
        except (OSError, subprocess.SubprocessError):
            pass
    processor = platform.processor().strip()
    if processor:
        return processor
    machine = platform.machine().strip()
    return machine or None


def _memory_bytes() -> int | None:
    try:
        page_size = os.sysconf("SC_PAGE_SIZE")
        pages = os.sysconf("SC_PHYS_PAGES")
    except (AttributeError, OSError, ValueError):
        return None
    if page_size <= 0 or pages <= 0:
        return None
    return int(page_size * pages)


def _hardware_info() -> HardwareInfo:
    return HardwareInfo(
        cpu=_cpu_name(),
        physical_cores=None,
        logical_cores=os.cpu_count(),
        memory_bytes=_memory_bytes(),
        machine=platform.machine(),
        platform=platform.platform(),
    )


def _git_info() -> tuple[str | None, bool | None]:
    repo_root = Path(__file__).resolve().parents[3]
    try:
        commit_proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if commit_proc.returncode != 0:
            return None, None
        commit = commit_proc.stdout.strip() or None
        status_proc = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        dirty = bool(status_proc.stdout.strip()) if status_proc.returncode == 0 else None
        return commit, dirty
    except (OSError, subprocess.SubprocessError):
        return None, None


def build_env_info(request: PqcBenchmarkRequest, suite_ids: Sequence[str]) -> EnvInfo:
    enabled_sig, enabled_kem = enabled_mechanisms()
    resolved = default_mechanisms()
    python_version, native_version = oqs_versions()
    commit, dirty = _git_info()
    libraries = {
        "cryptography": _package_version("cryptography"),
        "liboqs-python": python_version,
        "liboqs": native_version,
        "pydantic": _package_version("pydantic"),
        "delegbench": _package_version("delegbench"),
    }
    return EnvInfo(
        schema_version=1,
        timestamp=_iso_now(),
        os=platform.system(),
        os_release=platform.release(),
        python_version=platform.python_version(),
        python_implementation=platform.python_implementation(),
        platform_arch=platform.machine(),
        hardware=_hardware_info(),
        libraries=libraries,
        pqc_backend=resolved.backend,
        liboqs_version=native_version,
        sig_mechanisms=list(enabled_sig),
        kem_mechanisms=list(enabled_kem),
        git_commit=commit,
        git_dirty=dirty,
        seeds=[request.seed],
        pqc_suites=list(suite_ids),
        profile=request.profile,
        simulated=True,
    )


def run_benchmark(
    request: PqcBenchmarkRequest,
    *,
    slow_suite_iterations: int = 25,
    chain_verify_samples: int | None = None,
) -> PqcBenchmarkResult:
    """Run the PQC benchmark and return a contract-validated result.

    ``slow_suite_iterations`` caps keygen/sign/verify iterations for SLH-DSA so
    a run remains practical while each ``TimingStats.iterations`` honestly
    reports the actual count.
    """
    if slow_suite_iterations < 1:
        raise ValueError("slow_suite_iterations must be at least 1")
    suite_ids = list(request.suites) if request.suites else list(SUITE_IDS)
    suites = [get_suite(suite_id) for suite_id in suite_ids]
    suite_results = [
        _benchmark_suite(suite, request, slow_suite_iterations, chain_verify_samples)
        for suite in suites
    ]
    kem_result = _benchmark_kem(request)
    env = build_env_info(request, [suite.name for suite in suites])
    now = datetime.now(UTC)
    benchmark_id = f"pqc-{now.strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
    return PqcBenchmarkResult(
        schema_version=1,
        benchmark_id=benchmark_id,
        generated_at=_iso_now(),
        request=request,
        suites=suite_results,
        kem=kem_result,
        env=env,
    )


def write_benchmark_result(result: PqcBenchmarkResult, path: str | Path) -> Path:
    """Validate and write the benchmark JSON, returning the output path."""
    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    payload = result.model_dump(mode="json")
    validated = PqcBenchmarkResult.model_validate(payload)
    output_path.write_text(
        json.dumps(validated.model_dump(mode="json"), indent=2) + "\n",
        encoding="utf-8",
    )
    return output_path
