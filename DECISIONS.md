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
