# DelegBench Architecture

**Simulation, not production.** DelegBench is a research benchmark and simulation for
delegation-authorization protocols in multi-agent AI systems. Keys are generated and kept in
memory only. Nothing in this repository is intended to secure real systems, and every UI
surface and results bundle is labelled `SIMULATED`.

This document is owned by N01 (architect). The frozen interface contracts live in
`contracts/`, and the shared adapter ABC lives in `src/delegbench/adapters/base.py`.

## 1. System overview

DelegBench executes a reproducible matrix of experiments:

```
(run config: systems x suites x workload preset x attack toggles x seeds)
        |
        v
[workloads] --benign DAG + invocation requests--> [oracle] --ground-truth labels--+
        |                                                                         |
        +-------> [sim engine: discrete events, network, clock, RNG streams] <----+
                         |
                         v
               [protocol adapters: VDAP, RFC 8693, Macaroon, Biscuit/UCAN,
                CapWeave, A1, AIP reimplementation]
                         |  Token / Decision / serialize()
                         v
        [harness runner] --> events.ndjson, decisions.ndjson, summary.json, env.json
                         |                                  (results/<run_id>/)
                         +--> [metrics & stats: Wilson, bootstrap, paired]
                         +--> [FastAPI REST + SSE] --> [React UI: live, results, PQC,
                                                       attack lab, inspector]
```

Hard independence rules (enforced by import-lint tests):

- `src/delegbench/oracle/` never imports or reads `adapters/`.
- `src/delegbench/adapters/vdap/` implements its own scope-subset check and never imports
  `oracle/`.
- `src/delegbench/adapters/*` imports only the shared `Scope` (and I/O types) from
  `contracts/`; it never imports `attacks/` or `oracle/`.
- `src/delegbench/attacks/` uses only the `Adapter` ABC, `serialize`/`deserialize`, and the
  oracle; it must never read `src/delegbench/adapters/vdap/`.
- `src/delegbench/sim/` has no web or UI imports.
- Secret keys never appear in logs, events, decisions, bundles or API responses.

## 2. Module boundaries and ownership

| Path | Node | Responsibility | Must not |
|---|---|---|---|
| `contracts/` | N01 | Pydantic v2 models, JSON Schema, OpenAPI export, TS type generation | import from `src/delegbench` implementation packages |
| `src/delegbench/adapters/base.py` | N01 (frozen) | `Adapter` ABC, capability flags, contract re-exports | contain protocol logic |
| `src/delegbench/oracle/` | N03 | Scope lattice, `authorized(...)` ground truth | import adapters |
| `src/delegbench/pqc/` | N04 | Suite registry, signatures, hybrid, KEM, benchmarks | hand-roll primitives |
| `src/delegbench/sim/` | N06 | Discrete-event engine, clock, network, event bus, mock MCP/A2A | import web/UI |
| `src/delegbench/adapters/vdap/` | N07 | Reference VDAP protocol | import oracle |
| `src/delegbench/adapters/{rfc8693,macaroon,biscuit}/` | N08 | Baseline protocol adapters | claim unverified capabilities |
| `src/delegbench/workloads/` | N09 | Benign delegation DAG generator, edge-legal cases | invent oracle labels |
| `src/delegbench/attacks/` | N10 (frozen) | 15 attack classes, `AttackAttempt` generators | read `adapters/vdap/` source |
| `src/delegbench/adapters/{capweave,a1,aip_reimpl}/` | N11 | Competitor adapters/reimplementations | hide `reimplementation: true` |
| `src/delegbench/adversary/` | N12 | Adaptive budgeted attacker | add attacks after freeze outside `attacks/post_freeze/` |
| `src/delegbench/broken/` | N14 | Deliberately broken verifiers for sanity checks | be used as real systems |
| `src/delegbench/harness/` | N13 | Runner, metrics, stats, results bundle writer | fabricate metrics |
| `src/delegbench/api/` | N13 | FastAPI REST + SSE matching `contracts/openapi.json` | diverge from contracts |
| `src/delegbench/cli.py` | N13 | `delegbench run`, `pqc-bench`, `report` | bypass harness |
| `ui/` | N05, N15–N18 | Vite/React/shadcn UI from generated types | hardcode metrics |

The import direction is one-way: implementation packages may import `contracts`, while
`contracts` imports only Pydantic/FastAPI stdlib-adjacent libraries.

## 3. Data flow

1. **Workload generation (N09).** Seeded generator produces delegation DAGs (depth 1–8,
   fan-out 1–10, narrowing strategies, edge-legal cases) and invocation `Request`s. Each
   request is also labelled by the independent N03 oracle as `authorized` or `unauthorized`.
2. **Simulation (N06).** The discrete-event engine schedules issuance, delegation,
   invocation, revocation, network delay/jitter, partition/offline windows, and clock skew,
   using per-component seeded RNG streams. It emits `Event` records to NDJSON and SSE
   subscribers; `t_wall_ns` is stripped for determinism checks.
3. **Protocol execution (N07/N08/N11, N14).** Adapters receive only `Scope`, `Request`,
   `Token`, `AgentHandle` and return `Decision`. They never see oracle labels. Per-hop token
   bytes and gateway latency are captured by the harness.
4. **Attack generation (N10/N12).** Attack modules craft or mutate token bytes using
   `serialize`/`deserialize` and issue requests. An attack succeeds only when
   `decision == allow` and the oracle labels the request `unauthorized`.
5. **Harness and metrics (N13).** The runner writes one `DecisionRecord` per evaluated
   request, computes per-class detection (all-attacks and in-scope views), false-denial rate
   with Wilson 95% CI, latency and token-size percentiles by depth/suite, revocation
   propagation, audit completeness, and adaptive budget curves.
6. **Results bundle (N13).** Written to `results/<run_id>/` and indexed in SQLite.
7. **API and UI (N13, N05, N15–N18).** FastAPI serves runs, summaries, paged decisions,
   SSE event replay, PQC benchmarks/suites, token inspection, and environment info. The UI
   consumes generated TypeScript types and renders every chart with a `DataProvenanceFooter`.

## 4. Contract freeze (N01)

Pydantic models in `contracts/` are the single source of truth. All models inherit
`ContractModel` with `extra="forbid"`. Enumerations are `StrEnum`. Persisted top-level
artifacts include `schema_version: 1`; API version is `CONTRACT_VERSION = "1.0.0"`.

### 4.1 Scope

`Scope` fields:

- `resource: str` — hierarchical resource path, glob-aware (e.g. `/files/team/*`).
- `actions: set[Action]` — subset of `{read, write, delete, invoke}`.
- `caveats: dict[str, int | float | str | bool]` — optional caveats, e.g. `max_amount`.
- `expires_at: float | None` — expiry in simulated epoch seconds.
- `max_depth: int | None` — maximum delegation chain depth allowed under the scope.

`Scope` contains data only; subset/intersection/authorization logic belongs to N03 (oracle)
and VDAP's independent own check.

### 4.2 Adapter ABC (frozen)

`src/delegbench/adapters/base.py` defines `Adapter(ABC)` with attributes `name`, `version`,
`reimplementation` and methods `caps`, `setup`, `register_agent`, `issue_root`, `delegate`,
`invoke`, `revoke`, `serialize`, `deserialize`. `Capability` is defined in
`contracts/enums.py` and re-exported by the adapter package. Supporting types from
`contracts/models.py`: `AgentHandle`, `Request`, `Token`, `Decision`
(`{allow, reason_code, trace}`).

### 4.3 Events

`Event` is one NDJSON line and one SSE frame:
`{run_id, seq, t_sim, t_wall_ns, type, actor, payload}`. Valid `type` values:
`token_issued | delegated | invoke | decision | revoked | attack_attempt | alert |
run_started | run_finished`. `seq` is monotonic per run; `t_sim` is simulated time and
`t_wall_ns` is wall-clock capture (`perf_counter_ns`).

### 4.4 DecisionRecord and outcome mapping

`DecisionRecord` contains the required fields from MASTER_PROMPT N01 plus optional
provenance/grouping fields used by metrics: `run_id`, `seed`, `workload_case`, `strategy`,
`budget_queries`. Required fields: `request_id`, `system`, `suite`, `attack_id` (nullable),
`oracle_label` (`authorized|unauthorized`), `decision` (`allow|deny|na`), `reason_code`,
`latency_ns`, `token_bytes`, `chain_depth`, `link_bytes[]`.

`map_outcome(oracle_label, decision)` in `contracts/models.py`:

| oracle_label | decision | Outcome | Meaning |
|---|---|---|---|
| unauthorized | deny | TP | attack blocked |
| unauthorized | allow | FN | attack success |
| authorized | deny | FP | false denial |
| authorized | allow | TN | correct allow |
| any | na | NA | excluded (not a pass) |

Detection rate = TP / (TP + FN). False-denial rate = FP / (FP + TN). `attack_succeeded`
returns true only for `unauthorized + allow`.

### 4.5 Results bundle

Directory `results/<run_id>/`:

- `summary.json` — `ResultsSummary`: schema version, run config, seeds, per-system results
  (detection all/in-scope, per-attack metrics, Wilson false-denial rates and per-case rates,
  latency and token bytes by depth/suite, revocation propagation, audit completeness),
  adaptive curves, attack metadata, provenance.
- `events.ndjson` — one `Event` JSON per line.
- `decisions.ndjson` (or `decisions.parquet`) — one `DecisionRecord` per evaluated request.
- `env.json` — `EnvInfo`: hardware, OS, Python, library versions in `libraries`, PQC
  backend/liboqs version and mechanism names, git commit/dirty flag, seeds, suites, profile.
- optional `bundle.json` — `ResultsBundleManifest` with file sizes and SHA-256 digests.

Result metrics must be computed from actual runs; the only committed bundle
(`results/demo-seed/`) must be produced by the real harness and badged `DEMO SEED` in the UI.

### 4.6 REST and SSE API

The contract-only FastAPI app in `contracts/openapi_app.py` defines the surface exported to
`contracts/openapi.json`. N13 implements the same routes in `src/delegbench/api/`.

Required N13 endpoints:

| Method | Path | Response model |
|---|---|---|
| GET | `/protocols` | `ProtocolListResponse` |
| GET | `/attacks` | `AttackListResponse` |
| POST | `/runs` | `RunInfo` (202, body `RunConfig`) |
| GET | `/runs` | `RunListResponse` |
| GET | `/runs/{run_id}` | `RunInfo` |
| GET | `/runs/{run_id}/summary` | `ResultsSummary` |
| GET | `/runs/{run_id}/events` | SSE stream of `Event` JSON (`replay`, `speed`, `from_seq`) |
| GET | `/runs/{run_id}/decisions` | `DecisionPage` (`offset`, `limit`, filters) |
| POST | `/pqc/benchmark` | `PqcBenchmarkResult` (body `PqcBenchmarkRequest`) |
| GET | `/pqc/suites` | `PqcSuitesResponse` |
| GET | `/env` | `EnvInfo` |

Supplemental endpoints required by later UI specs:

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | UI connection status (`HealthResponse`) |
| POST | `/tokens/inspect` | Token Inspector decode/verify view (`TokenInspection`) |
| POST | `/attacks/replay` | Attack Lab "Replay this attempt" (`AttackReplayResponse`) |
| POST | `/pqc/lab/keygen` | PQC Lab keypair creation, public data only (`PqcKeygenResponse`) |
| POST | `/pqc/lab/sign` | PQC Lab signing; returns message/signature/components (`PqcSignResponse`) |
| POST | `/pqc/lab/kem/seal` | PQC Lab sealed-envelope demo (`KemSealResponse`) |

Secret keys never cross the API boundary. `POST /pqc/lab/sign` signs server-side with
in-memory key material keyed by `key_id`.

### 4.7 Export and generated artifacts

`make gen-types` runs `uv run python -m contracts.export --ts ui/src/types/api.ts`, which:

1. writes deterministic (sorted keys, 2-space indent, LF) `contracts/schemas/*.schema.json`;
2. writes deterministic `contracts/openapi.json`;
3. runs `pnpm -C ui exec openapi-typescript contracts/openapi.json -o ui/src/types/api.ts`.

No timestamps or absolute paths are embedded, so re-running produces byte-identical files.
CI fails if regeneration leaves a diff.

## 5. Storage and results layout

- SQLite run index (N13) tracks run id, config, status, timestamps, bundle path.
- Per-run directories live at `results/<run_id>/` (gitignored except `results/demo-seed/`).
- `events.ndjson` is the canonical audit trail; audit completeness measures whether each
  token chain can be reconstructed from events alone.
- Determinism: identical seed and config must produce identical events after stripping
  `t_wall_ns`; per-component RNG streams are derived from the run seed.
- `env.json` records pinned library versions and seeds for every bundle.

## 6. VDAP and `docs/vdap_spec.md`

No user-supplied `docs/vdap_spec.md` exists in this repository. Therefore **MASTER_PROMPT
section 7 is authoritative** for the VDAP reference design: root-issued links, link fields
`{v, suite, iss, sub, scope, not_before, exp, depth, max_depth, jti, parent_hash, aud}` plus
signature, ordered root-to-leaf token, holder-signed invocation proof, and the nine-step
gateway pipeline with distinct reason codes (`suite_allowed`, `identity`, `chain_binding`,
`attenuation`, `temporal`, `pop`, `replay`, `revocation`, `authorization`).

If a spec file is added later, N07 must document every delta from section 7 here and in
`DECISIONS.md` before implementation. VDAP's scope-subset check is implemented inside
`adapters/vdap/` and must not import the N03 oracle. VDAP must pass the same conformance and
attack suites as every competitor; any lost metric is reported honestly, and a perfect
score is only credible once N14's broken-verifier sanity matrix passes.

## 7. Simulation and reporting assumptions

- Keys live in memory; there is no HSM, no persistent key store, no production network.
- Latency includes simulated network model plus measured gateway verification time.
- PQC benchmark numbers are host-measured only; the `edge` profile runs the same benchmark
  for import from target hardware and must not be extrapolated in docs.
- Competitor adapters that rebuild behavior from papers/docs set `reimplementation: true`
  and are badged in the UI and docs. Unverified claims are recorded as `UNKNOWN` in
  `DECISIONS.md`.
- Attack attribution: semantic-fragmentation results are reported separately and only for
  systems claiming `aggregate_policy`. Post-freeze attacks are labelled and reported
  separately from the frozen N10 suite.

## 8. Consumer map

| Consumer | Contract usage |
|---|---|
| N03 oracle | `Scope`, `Action`, `OracleLabel` |
| N04 PQC | `PqcSuiteInfo`, `PqcBenchmarkRequest/Result`, `Pqc*Lab*` models, `EnvInfo` |
| N05/N15–N18 UI | generated `ui/src/types/api.ts`, every API response/request model |
| N06 sim | `Event`, `EventType`, `RunConfig`, `Decision` |
| N07/N08/N11 adapters | `Adapter` ABC, `Scope`, `Token`, `AgentHandle`, `Request`, `Decision` |
| N09 workloads | `Scope`, `Request`, `OracleLabel` |
| N10/N12 attacks | `AttackAttempt`, `AttackInfo`, `DecisionRecord` outcome helpers |
| N13 harness/API | all results, run, bundle, API models; OpenAPI paths |
| N20 exports | `ResultsSummary`, `EnvInfo`, `Provenance` |

## 9. Paper exports and reproduction

`delegbench report <run_id>` reads a completed bundle's `summary.json` and `env.json` and writes
LaTeX tables, SVG figures and report documents to `results/<run_id>/report/` (or `--output`).
Tables cover detection by attack and system (all-attacks and in-scope), false denial with Wilson
confidence intervals, latency by depth and token size by suite/depth. Figures mirror the UI chart
definitions and never plot missing or out-of-scope records as zero. Generated documents include
per-run `REPRODUCE.md` and `THREATS_TO_VALIDITY.md`. Root `REPRODUCE.md` documents the clean-clone
quick run/report flow exercised in CI; `docs/threats_to_validity.md` is the project-level draft.
