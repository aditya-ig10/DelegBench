# DECISIONS

Append-only log of architectural and build decisions made while executing `MASTER_PROMPT.md`.
Each entry records context, decision, and consequences. Orchestrator owns this file; any
agent assumption that affects interpretation goes here.

## N00 — Bootstrap

- **D0.1 Python toolchain**: `uv` with Python 3.12 (`.python-version`), src layout package
  `delegbench` under `src/`. Build backend `hatchling`. Lockfile `uv.lock` committed.
- **D0.2 Core dependencies**: `pydantic` v2, `fastapi`, `uvicorn`, `typer`, `cryptography`,
  `pyarrow`, `sse-starlette`, `httpx`, `numpy` pinned via `uv.lock`; dev group `pytest`,
  `pytest-cov`, `hypothesis`, `ruff`, `mypy`. PQC library (`liboqs-python` / noble sidecar)
  and protocol-specific libraries (`pymacaroons`, biscuit/UCAN binding) are added by N04/N08
  when their node lands, together with the lockfile update.
- **D0.3 UI workspace**: root `pnpm-workspace.yaml` with `ui/` package managed by pnpm 10.
  N00 creates only the workspace + vitest placeholder (`--passWithNoTests`); N05 owns the
  Vite/shadcn scaffold, `tsconfig`, eslint and real `lint`/`build`/`test` scripts. The
  Makefile runs `ui` lint/test only when the script exists in `ui/package.json`.
- **D0.4 Contract generation hook**: `make gen-types` invokes
  `uv run python -m contracts.export --ts ui/src/types/api.ts`. N01 owns
  `contracts/export.py` and the generated `ui/src/types/api.ts`; CI will verify a clean
  diff after regeneration (enabled in N01 when the generator lands).
- **D0.5 Results storage**: `results/*` is gitignored except `results/demo-seed/`, which may
  be committed only if produced by the real harness and badged `DEMO SEED` in the UI.
- **D0.6 Held-out attacks**: `src/delegbench/attacks/heldout/` is gitignored per section 5
  N12; generation/seed documentation is deferred to N12.
- **D0.7 CI**: GitHub Actions runs `uv sync --locked`, `pnpm install --frozen-lockfile`,
  `make lint`, `make test` on push and PR.
- **D0.8 Simulation disclaimer**: README and every UI surface state simulation-only, keys in
  memory, not production.

## W1 — N01 (Contracts)

- **D1.1 Contract package**: top-level `contracts/` package (included in the wheel and pytest
  pythonpath). Pydantic v2 strict models (`extra="forbid"`) across `enums.py`, `models.py`,
  `results.py`, `pqc.py`, `inspection.py`, `api.py`, plus `registry.py` and `openapi_app.py`.
  `CONTRACT_VERSION = "1.0.0"`, persisted artifacts carry `schema_version: 1`. Export is
  deterministic: `contracts/schemas/*.schema.json`, `contracts/openapi.json`,
  `ui/src/types/api.ts` via `openapi-typescript` (pinned in `ui/package.json`).
- **D1.2 Adapter ABC location**: frozen `Adapter` ABC and `Capability` re-export live in
  `src/delegbench/adapters/base.py` (imports only `contracts`). `Token` is a generic adapter
  envelope `{system, suite, token_id, chain_depth, link_bytes, payload}`; protocol payloads live
  in `payload`, `serialize`/`deserialize` own byte conversion.
- **D1.3 Outcome/NA semantics**: `map_outcome` maps unauthorized+deny=TP, unauthorized+allow=FN,
  authorized+allow=TN, authorized+deny=FP, `na`=NA. `RateEstimate.rate = null` is N/A and is never
  treated as a pass. Detection carries separate `all_attacks` and `in_scope` views.
- **D1.4 DecisionRecord extensions**: required N01 fields kept verbatim; optional `run_id`,
  `seed`, `workload_case`, `strategy`, `budget_queries` added to support per-case false-denial
  breakdowns, adaptive budget curves and paging.
- **D1.5 Supplemental API endpoints** beyond N13's list (for N17/N18 UI): `GET /health`,
  `POST /tokens/inspect`, `POST /attacks/replay`, `POST /pqc/lab/keygen`, `POST /pqc/lab/sign`,
  `POST /pqc/lab/kem/seal`. PQC Lab performs signing server-side with in-memory keys; secrets
  never cross the API. N13 must implement the API to match `contracts/openapi.json`.
- **D1.6 RunConfig defaults**: `systems`/`suites` lists, `seed` + `n_seeds` (default 5),
  `depth=4`, `fan_out=3`, `narrowing_strategy="uniform"`, `attack_toggles` with adaptive budgets
  {10, 100, 1000, 10000}. AttackClassId enumerates the 15 classes from N10; semantic fragmentation
  is class 15 and reported separately.
- **D1.7 VDAP spec**: no `docs/vdap_spec.md` was supplied; `MASTER_PROMPT.md` section 7 is
  authoritative. Recorded in `docs/architecture.md`.

## W1 — N02 (Competitor research)

- **D2.1 Research snapshot**: 2026-12-26, sources in `src/delegbench/adapters/COVERAGE.md` and
  `docs/coverage/`. Every cited source URL was re-verified by the orchestrator (HTTP 200) except
  `pypi.org/pypi/a1-ai/json` and `pypi.org/pypi/capmas/json` (HTTP 404, recorded as not found).
- **D2.2 Adapter strategies**: CapWeave `wrap` (PyPI `capweave==0.1.1`, MIT); A1 `reimplement`
  (PyPI `a1-ai` 404; `a1identity==2.8.0` is an HTTP client to an external gateway); AIP-style
  `reimplement` (`aip_reimpl`, reference package `agent-identity-protocol==0.6.0`); Biscuit
  `wrap` (`biscuit-python==0.5.0`); Macaroons `wrap` (`pymacaroons==0.13.0`); RFC 8693
  `reimplement` (no reference implementation); CAPMAS, HDP, SentinelAgent, AuTHENA, UCAN `skip`
  (reasons per COVERAGE.md). All reimplementations must set `reimplementation: true` and include
  a README listing reproduced vs omitted behavior.
- **D2.3 UNKNOWNs (from N02, recorded per hard rule 7)**:
  - VDAP/DelegBench license — UNKNOWN (no `LICENSE` file and no license field in `pyproject.toml`).
  - CAPMAS code license — UNKNOWN (no LICENSE in anonymized repo).
  - A1 peer-reviewed paper — UNKNOWN (repo `spec/A1-PROTOCOL.md` is normative); A1 gateway
    runnability in this environment — UNKNOWN (Docker/Rust/Redis/Postgres stack not exercised).
  - HDP protocol-version alignment — UNKNOWN (`hdp-core-py 0.1.0` says 0.1/0.2 vs IETF draft -04).
  - SentinelAgent code availability — UNKNOWN (paper claims open-source; no repo/package URL
    found; PyPI `sentinel-agent 0.1.8` is unrelated).
  - SentinelAgent code license — UNKNOWN; SentinelAgent install method — UNKNOWN.
  - AuTHENA code availability — UNKNOWN (release pending institutional authorization).
  - AuTHENA code license — UNKNOWN; AuTHENA language/install method — UNKNOWN.
  - UCAN `py-ucan` spec compatibility — UNKNOWN (`py-ucan 1.0.0` from 2024-08-09 vs spec v1.0.0;
    pins `cryptography<44`).
  - CapWeave external publication/DOI verification — UNKNOWN (in-repo paper verified; Zenodo DOI
    resolver returned HTTP 403; peer-review/venue status unverified).
  - PyPI `capweave` exact version found: `0.1.1` (2026-12-18, MIT). PyPI `a1-ai`: not found
    (HTTP 404); relevant package is `a1identity` 2.8.0 (MIT OR Apache-2.0) and npm `a1-ai` 2.8.0.

## W2 — N03 (Oracle)

- **D3.1 Resource glob semantics**: hierarchical `/`-separated segments; leading/trailing/repeated
  slashes normalized; empty resource = empty language (matches nothing, subset of everything);
  `*` matches within one segment, a segment of only `*` matches one non-empty segment, `**`
  matches zero or more whole segments; all other characters (including `?` and `[`) literal.
  Containment is language inclusion via finite-automaton product check (not string comparison);
  preorder, antisymmetry only up to language equality.
- **D3.2 Caveats**: `max_*` keys are upper bounds on the matching request arg, `min_*` keys are
  lower bounds; other numeric caveats compare by equality; bools/strings exact type+value.
  Narrowing may add/tighten caveats; removing a parent caveat is widening. Missing request arg
  fails the caveat; bounds inclusive; extra request args unrestricted.
- **D3.3 Expiry/depth**: `expires_at=None` = infinite; valid iff `now < expires_at` (half-open);
  child expiry <= parent expiry. Root depth 0, each delegation increments; link at index `i`
  usable iff `max_depth is None or i <= max_depth`; child max_depth <= parent max_depth.
- **D3.4 `authorized`**: true iff chain non-empty, no link `token_id`/`issuer_id` in revoked_set,
  every link within its max depth and unexpired at `now`, every child scope subset of parent,
  and leaf scope allows request. `audience` is not part of `Scope` and not evaluated by oracle.
  Public API exported from `delegbench.oracle`; `tests/test_import_lint.py` enforces stdlib +
  contracts only (96% test coverage).

## W2 — N04 (PQC core)

- **D4.1 Backend**: `liboqs-python` 0.17.0 with native liboqs 0.17.0 installed (`uv.lock`);
  standard FIPS mechanism names `ML-DSA-44/65/87`, `SLH_DSA_PURE_SHA2_128S`, `ML-KEM-768`.
  Legacy-only mechanism sets raise loudly (no Dilithium/Kyber/SPHINCS+ substitution).
  `DELEGBENCH_PQC_BACKEND=liboqs|auto` works; `noble` raises explicit unavailable error because
  section 6.6's fallback condition did not trigger (sidecar not created).
- **D4.2 Domain/message binding**: signed message = `domain_tag || suite_id || payload`; tags
  exported include `DELEGBENCH/v1/delegation-link`, distinct invocation-proof and revocation tags.
  ML-DSA/SLH-DSA use `sign_with_ctx_str`/`verify_with_ctx_str` with the domain tag; Ed25519 has
  no context API so only the in-message tag binds it.
- **D4.3 Hybrid encoding**: length-prefixed Ed25519 + ML-DSA-65 components (4-byte big-endian
  lengths); same full message/context to both; verify executes every component check even when
  one fails/raises. FIPS 204 sizes verified exactly (44: 1312/2420, 65: 1952/3309, 87: 2592/4627;
  Ed25519: 32/64); SLH-DSA-SHA2-128s 32/64 pk/sk, sig 7856 B.
- **D4.4 KEM**: hybrid X25519 + ML-KEM-768; HKDF-SHA256 IKM = `ss_x25519 || ss_mlkem ||
  SHA256(KEM_CONTEXT || encapsulation)`; AES-256-GCM 12-byte nonce; blob framing `DBKEM1` with
  length-prefixed parts. `pqc/kem.py` exposes `seal`/`open`.
- **D4.5 Benchmark**: representative 256-byte link payload + signature per hop; chain verification
  latency measures per-link signature verification; quick mode 25 iterations (SLH capped at 3),
  full default 1000 (SLH capped at 25), actual counts reported per suite; `--profile edge` maps to
  contract `edge`, `--profile default` to `host`. CLI `src/delegbench/cli.py` currently has
  `pqc-bench` only; N13 extends it (do not replace the command). Quick output written to
  `results/pqc-bench-quick.json` (gitignored).
- **D4.6 Host-only measurements**: PQC timings are host-machine measurements; docs/UI must state
  they do not extrapolate to edge devices; `--profile edge` exists for target hardware.

## W2 — N05 (UI foundation)

- **D5.1 Stack**: Vite 8 + React 19 + TypeScript 5.9 + Tailwind 4 (CSS tokens) + shadcn components
  (all 33 required components under `ui/src/components/ui/`), Recharts via shadcn chart,
  `@xyflow/react`, dagre, TanStack Query/Table, Zustand, Zod, cmdk, sonner, framer-motion,
  @noble/post-quantum (for N17), Playwright, Vitest + React Testing Library. `ui/package.json`
  scripts: `dev`, `build`, `lint` (eslint + tsc), `test` (vitest run), `typecheck`, `preview`,
  `screenshots`. `openapi-typescript` retained for `make gen-types`.
- **D5.2 Shell/state**: app shell with sidebar, top bar (run selector, connection status, theme
  toggle, SIMULATED badge), command palette (Cmd/Ctrl+K), shortcuts help (`?`), loading/empty/error
  states, `DataProvenanceFooter` + `ChartFrame` (provenance wrapper mandatory for charts), typed
  API client and TanStack Query hooks generated from `ui/src/types/api.ts`, Zustand playback/UI
  stores, dark-first theme via small provider (`delegbench.theme`, localStorage) with light theme;
  `next-themes` left installed for later shadcn ecosystem use. Placeholder pages render honest
  empty states, no synthetic metrics/charts.
- **D5.3 Screenshots**: Playwright script `ui/scripts/screenshots.mjs` renders shell at
  375×812, 768×1024, 1440×900, saves PNGs to `ui/.artifacts/` (gitignored), checks no horizontal
  overflow and zero page errors; uses reduced-motion/dark; starts Vite preview (port 4179) or dev.
  shadcn-generated `cn` helper uses `cn@0.5.2`; app uses `@/lib/utils` (clsx + tailwind-merge).

## W2 — N06 (Simulation engine)

- **D6.1 Engine**: deterministic discrete-event priority queue with stable tie-break; simulated
  clock plus `time.perf_counter_ns()` wall capture; per-component RNG streams derived from seed
  (no global random); pluggable `NetworkModel` (latency, jitter, bandwidth, partition, offline
  windows); `EventBus` appends NDJSON and fans out to callbacks (web-free; N13 adds SSE); actors
  (`AgentActor`, `GatewayActor`), `MockMCPToolServer`, `MockA2AHop`, clock skew injection.
  Sim imports only stdlib + `contracts` (import-lint test enforces; no web/UI imports).
- **D6.2 Mock A2A semantics**: `MockA2AHop` validates target existence before emitting `delegated`;
  max hops allowed when `hops + 1 <= max_hops`; excess emits `alert` with `a2a_max_hops`.
- **D6.3 Determinism evidence**: same seed yields byte-identical `events.ndjson` after stripping
  `t_wall_ns`, including cross-process hash-seed test. 10k-event throughput measured ~99.6k
  events/s on this host (0.1004 s for 10,000 events; recorded in test output), not a benchmark
  guarantee across machines.

## W3 — N08 (Baseline adapters)

- **D8.1 Pinned libraries and truthfulness**: `macaroon` wraps `pymacaroons==0.13.0` (real
  HMAC-SHA256 macaroons; `reimplementation: false`), `biscuit` wraps
  `biscuit-python==0.5.0` (`import biscuit_auth`; real Ed25519 Biscuit blocks/Datalog;
  `reimplementation: false`), and `rfc8693` marks `reimplementation: true` at version `0.1.0`
  using `PyJWT==2.15.1` EdDSA + `cryptography` Ed25519 because RFC 8693 has no reference
  implementation. All three are classical-only: requested suites are accepted and recorded
  only as metadata, `Token.suite` reports the actual crypto (`hmac-sha256` or `ed25519`), and
  none claims `Capability.PQC`.
- **D8.2 Local scope semantics**: each adapter has its own duplicated `_scope.py` implementing
  D3.1–D3.3 (glob resource automaton containment, caveat narrowing/request satisfaction,
  half-open expiry `now < expires_at`, root depth 0 + `i <= max_depth`); adapters never import
  `oracle/`, `attacks/` or `vdap/`. RFC 8693 rejects widened exchange scopes at the AS; Macaroon
  and Biscuit append/accept them and the gateway denies with `attenuation_failed`.
- **D8.3 RFC 8693 exchange model**: delegation is an in-memory AS exchange that checks holder
  identity, parent revocation and scope subset, then mints a fresh EdDSA JWT with `chain`,
  nested `act`, leaf `jti`/`sub`/`scope`, and `exp` for finite scope expiry. The gateway
  introspects online; it does not claim `OFFLINE_VERIFY` because issuance/attenuation needs the
  AS. PyJWT timestamp verification is disabled in favor of `Scope.expires_at` + injected
  `adapter.clock` so synthetic expiry tests work; `aud` is fixed and not enforced by request
  audience. No `attenuation_failed` reason code because widening fails the exchange before a
  token exists. Revocation requires the recorded root authority when set.
- **D8.4 Macaroon metadata**: each link is stored in a first-party caveat
  `delegbench:link:v1:<base64url-json>` (canonical sorted JSON: index/JTI/issuer/subject/scope);
  `Verifier.satisfy_general` satisfies only that prefix and `Verifier.verify` checks the root
  HMAC. This is an internal simulation caveat vocabulary, not a general macaroon caveat
  standard; third-party caveats are unsupported. Revocation is in-memory verifier state.
- **D8.5 Biscuit metadata and wire determinism**: each block carries
  `db_link(index, jti, issuer, subject, scope_json)`, read by `query_all`; a Datalog policy
  compares `db_req_action` and `db_grant_action`, with Python leaf scope checks for resource and
  caveats. `biscuit-python` generates random ephemeral next-keypairs when building/appending
  blocks and exposes no deterministic RNG hook, so raw serialized Biscuit bytes differ between
  identical runs even though JTIs/test clocks/decisions/traces are deterministic. This is an
  honest deviation from byte-identical serialization: `tests/conformance/conftest.py` marks
  Biscuit `byte_deterministic=False` and tests logical determinism plus per-run round trips.
  Revocation checks both chain JTIs and native `revocation_ids`.
- **D8.6 Model limits**: all adapters are bearer tokens at `invoke` (no holder POP), have no
  replay protection/nonce cache, no audience evaluation (not in `Scope`), and no PQC. Keys and
  revocation state are in-memory simulation only, not production or thread-safe. Shared
  conformance lives in `tests/conformance/` with an extensible `AdapterSpec` factory list for
  N11/N13; baseline tests in `tests/baselines/` exercise every declared reason code.

## W3 — N07 (VDAP reference implementation)

- **D7.1 Pipeline/reason codes**: `VdapAdapter` implements the section 7 nine-step pipeline with
  distinct reason codes (`allowed`, `not_setup`, `malformed_token`, `suite_not_allowed`,
  `identity_invalid`, `chain_binding_failed`, `attenuation_failed`, `temporal_invalid`,
  `pop_invalid`, `proof_stale`, `replay_detected`, `revoked`, `audience_mismatch`,
  `out_of_scope`) and a full trace; every code is covered by a test. VDAP implements its own
  independent scope/glob subset check (`vdap/_scope.py`) and never imports the oracle.
- **D7.2 Crypto/token model**: links signed via `delegbench.pqc` with domain tag
  `DELEGBENCH/v1/delegation-link` and suite id in message; invocation proofs via
  `DOMAIN_TAG_INVOCATION_PROOF`; revocations via `DOMAIN_TAG_REVOCATION`. Token payload stored
  in contracts `Token` envelope with canonical JSON encoding + per-link `link_bytes`; suite is
  fixed per chain (no cross-suite mixing); keys kept in memory only with public-key-hash agent
  ids derived deterministically from seed.
- **D7.3 Temporal/replay/revocation**: bounded clock skew (default 30s) with injectable clock;
  invocation-proof test hooks allow crafted proofs; replay cache is bounded TTL with optional
  persisted state that survives gateway restart; revocation list is signed by the root
  authority and revoking a link jti revokes its subtree (gateway checks every link).
- **D7.4 Evidence**: 161 tests, 97% coverage on `delegbench.adapters.vdap`; happy path passes at
  depths 1, 4, 8 for all suites in `delegbench.pqc.SUITE_IDS`; serialize round-trip and
  secret-leak checks green.

## W3 — N09 (Benign workloads)

- **D9.1 Generation**: deterministic RNG streams from `delegbench.sim.rng.derive_seed(seed,
  "workload", name)`; `WorkloadConfig`/`DelegationNode`/`WorkloadInvocation`/`Workload` models
  in `workloads/models.py`, generator in `workloads/generator.py`; presets quick(2,2), standard
  (4,3), full(8,10) with `max_nodes` cap preserving a depth spine (full depth-8 fan-out-10 tree
  infeasible); default 4 invocations/node.
- **D9.2 Edge-legal cases**: >=15% edge-legal (observed 25–28.6% on seed 1); all six types
  present (exact boundary, near-expiry within 5s skew evaluated at expiry-2.5s, max depth,
  concurrent siblings, same-scope re-delegation, long 14-segment path). Labels solely from
  `oracle.authorized`; intentionally unauthorized cases cover resource/action/caveat/expiry/
  depth/revocation and match independent brute-force evaluator in tests (5 tests across seeds,
  presets, strategies). Determinism byte-identical for same seed incl. cross-process hash seeds.

## W3 — N10 (Frozen attack suite)

- **D10.1 Registry**: 15 attack class modules / 23 concrete attack ids registered with
  `AttackInfo` (class_number validated against `contracts.enums.AttackClassId`); success is only
  `decision.allow and oracle_label == unauthorized`. `AttackContext` carries adapter (ABC only),
  suite, seed, agents/holders, valid token/chain, request and oracle context; attempt metadata
  embeds `oracle_context` + `holder_agent_id`; generator API `generate_attack(attack_id, ctx)`,
  `generate_class`, `generate_all`. Test adapters `AlwaysAllow`/`AlwaysDeny` live in
  `attacks/testing.py`.
- **D10.2 Independence/freeze**: `tests/attacks/test_import_lint.py` whitelists imports to
  stdlib, contracts, `adapters.base`, `delegbench.oracle`; attacks never import/read
  `adapters/vdap`. Suite frozen with tag `attacks-frozen` at commit `0e020c3`; future attacks
  must go in `attacks/post_freeze/` and be reported separately. `semantic_fragmentation` is
  class 15, applicable to `aggregate_policy` systems and reported separately.
- **D10.3 Evidence**: 24 tests; AlwaysAllow loses 23/23 attacks; AlwaysDeny wins all attacks and
  has 100% false denial on authorized benign request; malformed tokens cleanly handled.

## W3 — N14 (Broken verifiers sanity check)

- **D14.1 Variants**: 8 broken variants in `src/delegbench/broken/variants.py` subclass the
  correct `VdapAdapter` and disable exactly one defense: `skip_expiry`, `accept_widened_scope`,
  `no_replay_cache`, `no_parent_hash`, `no_pop`, `ignore_revocation`,
  `accept_classical_only_on_hybrid`, `no_depth_check`; each still allows benign authorized
  requests. Registry exported from `delegbench.broken`.
- **D14.2 Sanity method**: `tests/sanity/probes.py` defines protocol-level adversarial probes
  mapped to the targeted attack classes and runs them against the reference verifier and each
  variant; `tests/sanity/matrix.py` generates `docs/sanity_matrix.md` from the real test run
  (no hand-entered values). Probes are direct verifier tests and are not N10 `AttackAttempt`s
  or benchmark headline metrics (disclosed in the matrix). Each variant shows 100% detection
  drop on its targeted class vs the reference, while other probed classes stay detected.
  Covered targeted classes: expiry_edge, scope_widening, replay, chain_splicing,
  use_after_revoke, stolen_token_no_key, suite_downgrade, depth_abuse (8 of 15; remaining
  classes have no N14 probe). 28 sanity tests pass.

## W4 — N11 (Competitor adapters)

- **D11.1 CapWeave wrapper**: `CapWeaveAdapter` wraps pinned `capweave==0.1.1`
  (`reimplementation=false`, version `0.1.1`) with real Ed25519 tokens, blinded caveats, PEP,
  PoP, signed REL revocation and fan-out budgets. Its declared caps are attenuation,
  chain_binding, offline_verify, proof_of_possession, replay_protection, revocation; it does not
  claim PQC, aggregate_policy or downgrade_protection. Mapping accommodations (documented in
  `src/delegbench/adapters/capweave/README.md`): CapWeave's strict depth decrease is encoded via a
  large offset to match benchmark non-strict depth; resource/caveat exactness is enforced by the
  adapter's own local lattice in addition to the PEP (conservative pattern approximation plus
  blinded caveats); blinded-caveat salts and timestamps are deterministic from the seed for
  simulation reproducibility; `Token.suite` is always `ed25519` with requested suite accepted as
  metadata only. Reason codes: `allowed`, `not_setup`, `malformed_token`, `invalid_signature`,
  `chain_binding_failed`, `attenuation_failed`, `depth_exceeded`, `expired`, `revoked`,
  `pop_invalid`, `replay_detected`, `out_of_scope`.
- **D11.2 A1 reimplementation**: `A1Adapter` (`reimplementation=true`, `2.8.0-reimpl`) reproduces
  the minimum authentication/authorization subset of `spec/A1-PROTOCOL.md` v2.8.0 from the public
  repo: `DelegationCert` fields/pre-image/fingerprint, `DyoloChain` root/hop binding,
  `NarrowingMatrix` subset checks, deterministic `jti`, replay nonce consumption, expiry/depth,
  fingerprint revocation. Honest deviations: keyed BLAKE2b (stdlib) substitutes for BLAKE3 because
  `blake3` is not a dependency (wires not interoperable); `SubScopeProof` is a deterministic
  signed scope commitment rather than full Merkle intent-tree proof; integer-second time with
  zero drift tolerance; nonces are single-use so a chain is single-use; revocation is local (no
  external RevocationStore); hybrid ML-DSA/PQC path, CBOR, receipts, passport storage,
  Redis/Postgres and gateway HTTP service are omitted. Caps: attenuation, chain_binding,
  offline_verify, replay_protection, revocation; no PoP, PQC, aggregate_policy or
  downgrade_protection. Reason codes: `allowed`, `not_setup`, `malformed_token`,
  `invalid_signature`, `chain_binding_failed`, `attenuation_failed`, `depth_exceeded`, `expired`,
  `revoked`, `replay_detected`, `out_of_scope`.
- **D11.3 AIP-style reimplementation**: `AipReimplAdapter` (`reimplementation=true`,
  `0.6.0-reimpl`) models the AIP draft-02 JWT-chain behavior used as behavioral reference from
  `sunilp/aip`: EdDSA JWT links joined by `~`, `prev` SHA-256 chain, `iss`/`sub`/`cnf` key
  binding, tool/expiry/budget/domain narrowing walk and leaf tool authorization via PyJWT +
  `cryptography`. `agent-identity-protocol` is not a dependency. Benchmark scope is mapped into
  `aip_tools` plus a signed `aip_bench` companion claim, with exact lattice enforcement locally
  (documented accommodation). Caps: attenuation, chain_binding, offline_verify only — V7
  revocation, PoP, replay protection, PQC, aggregate_policy and downgrade protection are not
  claimed; the known reference JWT `cnf`/`sub` binding and V7 revocation limits are recorded in
  its README. Legacy compact JWT, Biscuit/Datalog chained mode, MCP/A2A middleware and gateway
  services are omitted. Reason codes: `allowed`, `not_setup`, `malformed_token`,
  `invalid_signature`, `chain_binding_failed`, `attenuation_failed`, `depth_exceeded`, `expired`,
  `out_of_scope`.
- **D11.4 Evidence**: `tests/competitors` 33 passed, `tests/conformance` 47 passed + 1 skipped
  (AIP does not claim revocation), import-lint green for all adapters (no oracle/attacks/cross-
  adapter imports); all three adapters added to the shared conformance `AdapterSpec` list.
  No dependency was added beyond `capweave==0.1.1` pinned in `pyproject.toml`/`uv.lock` earlier;
  skipped systems remain per D2.2.

## W4 — N12 (Adaptive adversary)

- **D12.1 Architecture**: `delegbench.adversary` exposes `AdaptiveConfig`, `adaptive_attack`,
  `adaptive_attack_multi`, UCB1 bandit (`bandit.py`), six strategies (`.byte_mutation`,
  `field_aware_mutation`, `chain_splicing`, `replay_perturbation`, `link_reordering`,
  `suite_downgrade`), feedback state (`feedback.py`), CBOR/JSON/byte codecs, deterministic RNG
  streams and frozen-attack context helpers. Budget checkpoints default to Q in
  {10, 100, 1_000, 10_000}; success is only gateway allow + oracle unauthorized, matching N10.
  Strategy selection consumes acceptance plus `reason_code` feedback. `replay_perturbation` uses
  only adapter-observable unauthorized requests (not oracle-only revoked/expired state).
- **D12.2 Independence**: `tests/adversary/test_import_lint.py` enforces stdlib/contracts,
  `adapters.base`, `delegbench.oracle` and frozen `delegbench.attacks` public APIs only, forbids
  the reference adapter name/imports, and restricts file I/O to `heldout.py` (held-out material
  generation). No frozen attack module was modified (tag `attacks-frozen` unchanged).
- **D12.3 Held-out split**: 100-seed pool (base 0) with 80 public seeds and 20 reserved held-out
  seeds at positions `i % 5 == 4` (i.e. 5, 10, ..., 100). `generate_heldout_material()` writes
  `manifest.json` plus 20 seed files into gitignored `src/delegbench/attacks/heldout/`; only the
  generator/documentation are tracked.
- **D12.4 Optional LLM attacker**: `llm_attacker` defaults to false and no network client is
  bundled; enabling it requires an injected offline/local `LLMProvider`. N13 must wire the
  `--llm-attacker` CLI flag to `AdaptiveConfig(llm_attacker=True, llm_provider=...)`.
- **D12.5 Evidence**: `tests/adversary` 46 passed. Measured: AlwaysAllow 100% success (10/10) at
  Q=10; AlwaysDeny 0 successes; VDAP ed25519 seed 7 Q=10 had 0 successes and identical curve,
  strategy stats and reason counts on repeat. Same-seed curves are reproducible; document that
  VDAP wall-clock timestamps can make raw serialized bytes differ across runs while decisions and
  curve statistics remain reproducible. Stateful revocation replay classes are not observable via
  the public `Adapter` interface without explicit state changes, and are reported honestly.

## W4 — Verification

- `make lint` green (ruff check, ruff format --check, mypy --strict, UI eslint + tsc).
- `make test` green; `make gen-types` leaves no diff.
- `pytest tests/competitors tests/conformance tests/adversary tests/test_import_lint.py`:
  130 passed, 1 skipped.

## W5 — N13 (Harness, metrics, API)

- **D13.1 Harness modules**: `delegbench.harness` is split into `runner.py` (run execution,
  attack/benign evaluation, adaptive curves, per-system aggregation), `stats.py`
  (nearest-rank percentiles, Wilson intervals, deterministic percentile bootstrap, paired
  bootstrap), `store.py` (atomic bundle I/O plus SQLite run index, filesystem source of
  truth), `env.py` (pinned library versions, seeds, PQC suite provenance), `systems.py`
  (adapter registry/metadata) and `inspection.py` (generic token inspection via
  `deserialize`). Adapters never receive oracle labels.
- **D13.2 Metric semantics**: detection and false denial use Wilson 95% intervals; zero-trial
  cells are explicit N/A (`rate=None`, `ci_method="none"`), never 0 or 1. Detection is
  reported both for all attacks and in-scope attacks (attacks whose `required_defense_cap`
  the system claims; unclaimed classes contribute `na`, not pass). Latency p50/p95/p99 are
  grouped by (suite, depth) with a seeded bootstrap p99 CI; token bytes by (suite, depth)
  carry per-hop deltas. Benign evaluation runs each invocation on a fresh adapter state so a
  legitimate call cannot consume replay/revocation state for later trials.
- **D13.3 Honest revocation/audit metrics**: revocation propagation is derived from emitted
  `revoked` and decision events (synchronous workload revocations genuinely take 0.0 s of
  simulated time; `None` when no revocation decision was observed). Audit completeness is
  reconstructed from the written events (benign chains require `decision` plus matching
  `token_issued`/`delegated` link events with parent and depth; attack chains require
  matching `decision` and `attack_attempt` chain ids). The quick bundle honestly reports
  `capweave` 105/153 reconstructable chains; it is not forced to 100%.
- **D13.4 Results bundles**: each run writes `summary.json`, `events.ndjson`,
  `decisions.ndjson`, `env.json`, `run.json` and a digest manifest `bundle.json`. The
  manifest is written after `run_finished` and the final `run.json` so its hashes match the
  committed bundle files. Every bundle records Python/library versions (`env.json`), seeds,
  PQC suites and the git commit.
- **D13.5 API and OpenAPI parity**: `src/delegbench/api/app.py` implements the frozen
  contract surface plus the contract's PQC lab/inspection endpoints; `app.openapi()` equals
  `contracts/openapi.json` byte-for-byte (tested). SSE `/runs/{id}/events` replays stored
  events in `seq` order with `replay`, `speed` and `from_seq` controls and drains final
  events for terminal runs. Lab private keys live in memory only.
- **D13.6 CLI and optional LLM attacker**: `delegbench run` supports quick/standard/full/custom
  presets, system/suite/seed/depth/fan-out/narrowing/attack filters, adaptive budgets and
  `--results-dir`. Per D12.4, `--llm-attacker` is off by default and requires an explicit
  offline provider via `--llm-provider MODULE:FACTORY` plus adaptive mode; invalid
  combinations fail before a run is created rather than being silently ignored.
- **D13.7 Evidence**: `tests/api` + `tests/harness` add 56 tests (765 pytest passed, 1 skipped,
  including existing suites); `delegbench run --preset quick` wrote a schema-valid bundle
  (7 systems, 1071 decisions, 2261 events, 7 adaptive curves, manifest digests verified);
  `make lint`, `make test` and `make gen-types` (clean diff) green.


## W6 — UI nodes (N15–N18)

- **D6.1 Live simulation data flow**: `ui/src/features/live/` derives every graph node,
  edge state and event-log row from recorded harness events only. `useRunEventStream`
  consumes the API SSE endpoint with replay, deduplicates by `seq`, and reconnects on stream
  loss; `buildLiveGraph`/`timeline` are pure functions covered by unit tests. No UI mock data
  is used on the live page.
- **D6.2 Live components (N15)**: Added `DelegationGraph` (React Flow graph plus accessible
  list view, state colors and reason codes), `PlaybackControls` (play/pause, step, next
  denial, restart, speed, scrubber, lens and compare controls), `EventLog`,
  `RunConfigDrawer` (validated real `POST /runs`), `EntityDetailsSheet`,
  `LiveSimulationPanel` and rewired `LiveSimulationPage`. State presentation maps live in
  `state-presentation.ts`; `DelegationGraph` exposes edge path test ids for e2e checks.
- **D6.3 Prior W6 defects fixed**: Results seed-scope export now labels `derivedFromDecisions`
  selections as subset; token-diff size delta always shows its sign; adaptive-curve test
  expected rate corrected to the harness value; live event-stream effect no longer performs
  synchronous state updates; graph-model lint issue removed.
- **D6.4 Harness/API fixes**: `runner.execute_run` now publishes the completed bundle
  manifest before marking `run.json` terminal (with `tests/harness/test_store.py` coverage);
  API adds `CORSMiddleware` for local Vite dev/preview origins so the browser UI can fetch
  and open SSE streams against the FastAPI server. Both are simulation-only dev plumbing;
  no contract or metric semantics changed.
- **D6.5 N15 verification**: `pnpm -C ui lint`, `pnpm -C ui build`, `pnpm -C ui test`
  (21 files, 206 tests), `make lint`, `make test`, and `make gen-types` are green.
  `live-simulation.e2e.ts` passed against FastAPI on :8010 and Vite on :5173: created a
  quick run from the UI, verified delegated nodes appear, allow/deny edge strokes equal the
  `--allow`/`--deny` CSS colors, denial labels carry reason tooltips, and pause, step, scrub
  and restart all work. The Playwright config is still owned by N19 (no config committed
  here); N16–N18 e2e and final wave checks were completed later in D6.6–D6.8.
- **D6.6 N16 results verification**: Added `ui/src/features/results/__tests__/results-explorer.e2e.ts`
  and `no-hardcoded-chart-data.test.ts`. The browser test selects a real completed adaptive
  multi-system quick run from `/runs`, verifies run metadata and leaderboard, iterates every
  results tab asserting chart frames carry `data-provenance-footer` with run id, `SIMULATED`
  and simulation-only text, then checks downloaded CSV/JSON filenames, headers, row count,
  payload format, seed scope and system list. The honesty test reads all Recharts/ChartContainer
  source files under `ui/src` (excluding tests and shadcn chart wrapper) and rejects inline
  `data={[...` literals, numeric chart point objects and literal `*Data/*Series/*Points`
  bindings; it includes planted-bad and derived-data controls. This is a grep-style guard, not
  a claim that every numeric literal in chart config (ticks/radii/timeouts) is absent.
- **D6.7 N17/N18 verification**: Existing PQC Playwright suite passed 4/4 (ML-DSA-44
  keygen/sign/browser verify/tamper, hybrid downgrade, KEM seal bytes, benchmark provenance).
  Added `ui/src/features/attacks/__tests__/attack-lab.e2e.ts`: (1) launches the default
  selected-class adaptive quick run, waits for terminal `completed`, and confirms the curve
  point for budget 100 and attempt feed populate without reload; (2) submits the raw JSON
  non-narrowing test token to `/inspector`, confirms `attenuation` / `scope_not_narrower`,
  chain link 1 highlighted with a failing badge and link 0 not failing. The token is a test
  fixture only; all production chart data remains API-derived.
- **D6.8 W6 end-to-end and race hardening**: A parallel 4-worker e2e run exposed an N15 race:
  the live test recorded `completedNodeCount` before the run finished streaming. The test now
  waits for `live-run-status` = `completed` and a stable node count before snapshotting.
  Full temporary-config run: 8/8 Playwright tests green. Final `make lint`, `make test`
  (765 pytest passed, 1 skipped; 22 vitest files / 210 tests) and `make gen-types` (clean diff)
  green. Temp config/results were removed; N19 still owns the committed config and `ui/e2e/`.

## W7 — N19 (E2E and visual QA)

- **D19.1 Playwright harness**: committed `ui/playwright.config.ts` serves FastAPI on `127.0.0.1:8010` and Vite on `5173` (avoiding the local :8000 conflict), keeps results in repo-root `.e2e-results/` (gitignored) so Vite/Tailwind do not watch them, seeds one real `quick` run via global setup, and matches both existing feature e2e files and `ui/e2e/*.spec.ts`.
- **D19.2 Coverage**: accessibility audits nine surfaces in both themes via axe WCAG 2 A/AA tags and fails on serious/critical violations; keyboard navigation covers tab focus, command palette search/arrows/enter, Escape, `?` shortcuts, sidebar links and theme toggle; error-state tests block API calls and mock a failed run (asserting no charts or graph nodes render); performance budgets cover initial load and a test-only synthetic 500-link SSE fixture (502 nodes) plus list-view interaction; 12 masked screenshot baselines cover Results and Live at 375/768/1440 in light/dark. The synthetic SSE payload exists only inside the Playwright test fixture and is never a production or results-bundle data source.
- **D19.3 Fixes found by N19 QA**: removed the seed-filter trigger `aria-label` that omitted its visible text; pass Slider `aria-label`/`aria-labelledby`/`aria-valuetext` to the thumb; made the event-log scroll region focusable; removed the PQC suite-card `aria-label` so the visible text forms the accessible name (unit test updated to regex); darkened light `--primary`/`--muted-foreground`/`--warn` and removed opacity-dimmed muted text; replaced the command palette separator with a presentational hidden divider so the listbox owns only allowed children; waited for Select/modal close transitions before audits; made the top bar hide breadcrumb/connection labels below `lg` and shrink the run selector at `md` so controls no longer overlap at 768px.
- **D19.4 Verification**: `make e2e` 20/20 passed; `pnpm -C ui lint` green; `pnpm -C ui test` 22 files / 210 tests passed; final `make lint`, `make test`, `make gen-types` clean.

## W7 — N20 (Docs and paper exports)

- **D20.1 Report export module**: `src/delegbench/harness/export.py` derives every generated
  artifact from `summary.json` and `env.json`. `generate_report(store, run_id, output_dir=None)`
  writes to `<bundle>/report` by default: LaTeX tables `detection_by_attack.tex` (all-attacks and
  in-scope views), `false_denial.tex` (per system and workload case), `latency_by_depth.tex`,
  `token_size_by_depth.tex`, `provenance.tex`; SVG figures mirroring UI chart definitions
  (detection heatmap/bars, false denial by system/case, per-suite latency p50/p99, token bytes,
  adaptive curves when present); documents `README.md`, `REPRODUCE.md` and
  `THREATS_TO_VALIDITY.md`. Missing/out-of-scope values render `N/A`, never zero; reimplementations
  carry a `\dagger` mark and post-freeze attacks `\ddagger`. Wilson intervals reuse
  `harness.stats.wilson_interval`. Tables require `booktabs` and `graphicx`.
- **D20.2 CLI**: `delegbench report <run_id>` supports `--output/-o` and `--results-dir`; missing
  `summary.json`/`env.json` exits 1 with a clear error. No bundle is mutated except the optional
  `report/` directory; all report files are deterministic functions of the bundle inputs.
- **D20.3 Docs and CI**: root `REPRODUCE.md` documents locked setup, exact quick/standard/full
  commands, seeds, report commands, pinned-version extraction from `env.json`, PQC/UI checks and
  determinism limits. `docs/threats_to_validity.md` is the project-level draft covering author
  bias, reimplementation fidelity, simulation-only limits, host-only PQC timings, semantic/attack
  coverage, statistical limits and provenance. `docs/architecture.md`, `docs/threat_model.md`
  and `README.md` link the exports. `.github/workflows/ci.yml` runs the documented quick
  run + report flow from a clean clone and checks expected artifacts.
- **D20.4 Evidence**: 7 targeted export/CLI tests pass; report generated on a real quick bundle
  (5 tables, 14 SVG figures, 3 documents; all SVG parsed); exact root `REPRODUCE.md` quick
  commands passed from a fresh temporary git clone with `uv sync --locked`; `make lint`,
  `make test` (772 pytest passed, 1 skipped; 210 vitest passed) and `make gen-types` clean.

## W8 — N21 (Integrity audit)

- **D21.1 Initial audit FAIL and routing (item 9)**: The first N21 pass found that
  `docs/threats_to_validity.md` and the generated per-run `THREATS_TO_VALIDITY.md` only
  asserted that VDAP losses would be reported, without listing actual losses. The auditor
  routed this back to N20 instead of marking the item PASS. N20 follow-up commit `20b3557`
  adds `docs/threats_to_validity.md` §8 with observed clean-run latency/token-size losses
  and caveats, and adds `_vdap_loss_lines` to `harness/export.py` so every per-run report
  derives latency, token-size, detection, false-denial, audit and adaptive losses from its
  own `summary.json`. Re-audit passed; no open FAIL remains.
- **D21.2 Clean-clone evidence correction**: During N21, the earlier N20 temporary clone was
  found to have `git_dirty=true` at commit `95ca288`, so it was not accepted as clean
  evidence. A true fresh clone at `982dab5` ran `uv sync --locked`, the documented quick run
  (`run-20261226T145954Z-d5a70b00`, 1071 decisions, 7 systems, `git_dirty=false`) and report
  (5 tables, 14 SVG figures, 3 documents). The corrected clean clone is used as audit
  evidence; the later exporter regenerated the loss section over that bundle.
- **D21.3 Final audit result**: `docs/AUDIT.md` lists all ten checklist items with evidence;
  all **10/10 PASS** after D21.1. Evidence: import-lint 18 passed (oracle and attacks
  independent); `attacks-frozen` at `0e020c3` with no tracked attack changes since; UI
  no-hardcoded-chart-data 4 passed and docs/export metrics provenance checked; sanity matrix
  8/8 broken variants with 100-point targeted drops; determinism/sanity/export targeted 63
  passed; reimplementation true systems (`rfc8693`, `a1`, `aip_reimpl`) badged in UI, exports
  and docs; 19 results bundles have valid `env.json` with 19 pinned libraries; crypto uses
  vetted libraries only; losses are now documented and dynamically exported; perfect-score
  credibility explanation present with N14.
- **D21.4 Verification**: `make lint`, `make test` and `make gen-types` (clean diff) green;
  full pytest **774 passed, 1 skipped**; Vitest **22 files / 210 tests passed**. Work remains
  committed locally only; never push.
