# STATUS

Current wave: W1 (complete) → next W2 {N03, N04, N05, N06}

| Wave | Node | Agent | Status | Notes |
|---|---|---|---|---|
| W0 | N00 | orchestrator | DONE | Bootstrap complete; `make lint`, `make test` green |
| W1 | N01 | architect | DONE | Contracts frozen, gen-types deterministic, 27 contract tests green |
| W1 | N02 | researcher | DONE | COVERAGE.md + per-system notes; all cited URLs resolve (verified) |
| W2 | N03 | protocol-engineer | PENDING | Oracle |
| W2 | N04 | crypto-engineer | PENDING | PQC core |
| W2 | N05 | ui-engineer | PENDING | UI foundation |
| W2 | N06 | sim-engineer | PENDING | Sim engine |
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
