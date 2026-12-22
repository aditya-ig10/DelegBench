# Threats to Validity

**Simulation, not production.** DelegBench is a seeded research benchmark, not a deployment.
Keys live in memory only, and every table, figure and UI surface is badged `SIMULATED` or carries
a provenance footer. The per-run export
`results/<run_id>/report/THREATS_TO_VALIDITY.md` applies these threats to a specific bundle,
including its seeds, environment and recorded provenance.

## 1. Author bias and benchmark independence

DelegBench's reference design (VDAP) was authored by the same team that authored the benchmark.
A favorable or perfect VDAP score is therefore not self-validating evidence. Several structural
controls limit self-serving results:

- The N03 oracle imports no adapter; submission code cannot influence ground-truth labels.
- The frozen N10 attack suite is isolated from VDAP source and tagged `attacks-frozen`; later
  attacks may only be added under `attacks/post_freeze/` and are reported separately.
- The N14 sanity matrix runs each deliberately broken verifier variant against targeted probes
  and shows the benchmark detects the injected failure modes (see `docs/sanity_matrix.md`).
- Every result reports both all-attacks and in-scope views; `N/A` cells are never treated as
  passes, and VDAP losses to competitors are reported rather than hidden (§8).

A perfect VDAP score therefore requires an explanation rather than being accepted as
self-validating. N14 executes eight deliberately broken verifier variants (one per injected
failure mode) against targeted probes, and every variant shows a 100-percentage-point targeted
detection drop relative to the correct reference verifier (`docs/sanity_matrix.md`). That
demonstrates the benchmark can catch broken verifiers; it does not make VDAP correct by itself.
Credibility for a perfect score rests on the independent N03 oracle, the frozen N10 attack suite,
both all-attacks and in-scope reporting, the N14 sensitivity check, and transparent reporting
of any non-security losses such as latency or token size.

Readers should still treat relative results as produced by an interested party, inspect the raw
bundles, and check `docs/AUDIT.md` and `DECISIONS.md` for independent integrity evidence.

## 2. Reimplementation fidelity

Adapters marked `reimplementation: true` rebuild protocol behavior from papers, specifications
or documentation rather than wrapping the original implementation. They are badged in the UI,
marked with a dagger in report tables, and documented in adapter READMEs and `DECISIONS.md`.
Results for those adapters must not be assumed to match the original protocols' production code,
full feature set or interoperability. The affected systems, omitted behavior and mapping
accommodations are enumerated in `src/delegbench/adapters/COVERAGE.md` and each adapter's README.

## 3. Simulation versus production

The harness drives a discrete-event simulation with mocked MCP/A2A peers, a simulated network
model, synthetic clock skew and in-memory keys. It does not exercise an HSM, persistent key
store, TLS termination, production gateway, real external agent, or operating-system isolation.
Latency includes simulated network delay plus measured host-side verification time; revocation
and replay behavior follow the recorded simulation events. No claim is made about production
security, availability, side channels, fault injection, memory compromise or deployment safety.

## 4. Hardware limits and PQC measurements

PQC and latency measurements are host-only by default (`profile: host`). They depend on the CPU,
operating system, Python build, `liboqs` version and available optimized code paths; they must
not be extrapolated to edge devices or other hardware. Use `pqc-bench --profile edge` on target
hardware before making such claims. PQC suites evaluate cryptographic agility, byte sizes and
timing behavior, not resistance to a live quantum adversary. Primitives come from vetted pinned
libraries, not custom cryptography.

## 5. Semantic-coverage and attack-suite limits

Attack coverage is limited to the frozen attack classes in the N10 suite, plus any separately
reported post-freeze additions. Attacks are deterministic protocol-level models rather than an
exhaustive open-ended natural-language or social-engineering adversary. Semantic fragmentation
applies only to systems claiming `aggregate_policy` and is reported separately. Adaptive results
cover only the recorded query budgets and strategy set. Capability rows that a system does not
claim are `N/A` in the in-scope view and are never counted as successful defenses.

## 6. Statistical and workload limits

Detection and false-denial estimates are empirical rates over sampled decisions, with Wilson 95%
confidence intervals. Small samples yield wide intervals; different seeds, workload presets,
narrowing strategies, depth or fan-out can change results. Multiple systems and attack classes
are compared descriptively without multiplicity-adjusted significance tests. Workload labels
come from the independent oracle but still reflect the modeled scope semantics and generated
edge cases in N09.

## 7. Provenance and reproducibility

Every bundle records seeds, decisions, git commit, host details and resolved library versions in
`env.json`. `delegbench report <run_id>` derives all tables, figures and per-run documents from
`summary.json` and `env.json`; nothing is hardcoded. Root `REPRODUCE.md` gives exact clean-clone
commands, and CI executes the quick run and report flow. Host-specific timings, timestamps and
`run_id` vary between runs, so byte-level reproduction requires the recorded commit and a clean
working tree.

## 8. Observed VDAP losses (quick-run evidence)

Honest reporting requires listing actual losses, not merely promising not to hide them. The
project-level evidence below comes from the clean-clone quick run
`run-20261226T145954Z-d5a70b00` at commit `982dab5` with `git_dirty=false` (1071 decisions,
7 systems; regenerate with the commands in `REPRODUCE.md`). Each per-run generated
`THREATS_TO_VALIDITY.md` computes the same comparison from its own `summary.json`.

VDAP tied for best on the recorded security outcomes in this run — detection 69/69 (100%) on
all attacks, in-scope detection 66/66 (100%), false denial 0/63 (0%), audit reconstruction
153/153 (100%), revocation observed 3/3, and adaptive attacker success 0/10 at Q=10 and 0/100
at Q=100. It still **lost** on latency and token size:

| Metric (lower is better) | VDAP | Competitor evidence | Scope of VDAP loss |
|---|---|---|---|
| Latency p50 / p95 / p99 | `ed25519`, depth 0: 343125 / 419917 / 419917 ns | `macaroon`: 68417 / 115834 / 115834 ns | Slower than `rfc8693`, `macaroon`, `a1` and `aip_reimpl` in all 9 suite×depth cells for each percentile; `biscuit` p50 9/9 and p95/p99 8/9; `capweave` p50 7/9 and p95/p99 4/9 |
| Mean token bytes | `ed25519`, depth 0: 596 B | `biscuit`: 391 B | `biscuit` smaller in all 9 suite×depth cells; `macaroon` 8/9; `rfc8693` 7/9; `capweave`, `a1`, `aip_reimpl` 6/9 |
| Mean / p50 / p99 token bytes | `hybrid-ed25519-mldsa65` depth 0: 5046 B; `mldsa65` depth 0: 4920 B | `aip_reimpl` 795 B; `biscuit` 391 B | All six competitors were smaller on mean, p50 and p99 in all 6 hybrid/ML-DSA suite×depth cells (competitor means 391–3384.75 B vs VDAP 5046–15229.75 B) |

The PQC token-size comparison needs context: the classical and non-PQC competitor adapters
serialize classical-sized tokens even when a PQC suite is requested, whereas VDAP enforces the
requested PQC suite. Those smaller token rows therefore measure serialized output under the
requested suite, not like-for-like post-quantum security. Some competitor cells record zero
latency or token bytes for failed or delegation-denied requests; those raw values count as
recorded losses here, but they reflect denial paths (for example, CapWeave's false-denial rate
is 39/63) rather than cleanly verified token handling. The latency gaps are also host-only
timing subject to §4 and simulation limits in §3; they are real recorded losses and are reported
as such. Non-security losses do not change the security tie, and they do not turn a perfect
security score into self-validating evidence (see §1 and `docs/sanity_matrix.md`).
