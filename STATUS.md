# STATUS

Current wave: W2 (complete) → next W3 {N07, N08, N09, N10, N14}

| Wave | Node | Agent | Status | Notes |
|---|---|---|---|---|
| W0 | N00 | orchestrator | DONE | Bootstrap complete; `make lint`, `make test` green |
| W1 | N01 | architect | DONE | Contracts frozen, gen-types deterministic, 27 contract tests green |
| W1 | N02 | researcher | DONE | COVERAGE.md + per-system notes; all cited URLs resolve (verified) |
| W2 | N03 | protocol-engineer | DONE | Oracle 96% coverage, import-lint green |
| W2 | N04 | crypto-engineer | DONE | liboqs 0.17.0; 106 PQC tests; pqc-bench quick JSON |
| W2 | N05 | ui-engineer | DONE | Shell + 33 shadcn comps; 37 vitest; screenshots 375/768/1440 |
| W2 | N06 | sim-engineer | DONE | 61 tests; deterministic NDJSON; ~99.6k events/s 10k test |
| W3 | N07 | protocol-engineer | PENDING | VDAP protocol |
| W3 | N08 | protocol-engineer | PENDING | Baseline adapters |
| W3 | N09 | sim-engineer | PENDING | Benign workloads |
| W3 | N10 | adversary-engineer | PENDING | Attack suite |
| W3 | N14 | qa-engineer | PENDING | Broken verifiers |
| W4 | N11 | protocol-engineer | PENDING | Competitor adapters |
| W4 | N12 | adversary-engineer | PENDING | Adaptive adversary |
| W5 | N13 | backend-engineer | PENDING | Harness, metrics, API |
| W6 | N15 | ui-engineer | PENDING | Live simulation UI |
| W6 | N16 | ui-engineer | PENDING | Results UI |
| W6 | N17 | ui-engineer | PENDING | PQC lab UI |
| W6 | N18 | ui-engineer | PENDING | Attack lab and inspector UI |
| W7 | N19 | qa-engineer | PENDING | E2E and visual QA |
| W7 | N20 | architect | PENDING | Docs and paper exports |
| W8 | N21 | auditor | PENDING | Integrity audit |

## Blockers

None.

## Verification log

- N00: `make lint` green (ruff check, ruff format --check, mypy strict). `make test` green (pytest, vitest placeholder with no tests). `.opencode/agents/` contains all 10 Appendix A agents.
- N01: `make gen-types` produces `ui/src/types/api.ts` + `contracts/openapi.json` + 63 schemas, byte-identical on rerun; `pytest tests/contracts -q` 27 passed; `make lint` and `make test` green.
- N02: `COVERAGE.md` has 12 system rows (11 prior art + VDAP), PyPI `capweave` 0.1.1 and `a1-ai` 404 findings recorded; 25 cited URLs spot-checked (all 200; 404s documented as not found); UNKNOWNs appended to DECISIONS.md.
- N03: `pytest tests/oracle tests/test_import_lint.py -q` 110 passed; oracle coverage 96%; `make lint`/`make test` green.
- N04: `pytest tests/pqc -q` 106 passed; `delegbench pqc-bench --quick` writes `results/pqc-bench-quick.json` (validated against `PqcBenchmarkResult`); liboqs 0.17.0 standard mechanisms; FIPS sizes exact.
- N05: `pnpm -C ui build`, `pnpm -C ui test` (37 passed), `pnpm -C ui lint` green; screenshots `ui/.artifacts/shell-{375,768,1440}.png` verified dimensions.
- N06: `pytest tests/sim -q` 61 passed; determinism byte-identical after stripping wall-clock; throughput test 10k events in ~0.1004 s; sim import-lint green.
