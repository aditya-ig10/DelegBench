# Coverage notes index (N02)

Research snapshot: **2026-12-26**.

Primary deliverable: [`src/delegbench/adapters/COVERAGE.md`](../../src/delegbench/adapters/COVERAGE.md).
This directory holds per-system evidence notes supporting that table.

## Method

- Read each primary paper/spec/IETF draft/RFC and upstream README/docs.
- Checked upstream repo licenses from repository files/API; checked PyPI JSON metadata.
- Ran clean Python 3.12 virtualenv installs/imports for the candidate Python packages
  (`capweave`, `a1identity`, `pymacaroons`, `biscuit-python`, `agent-identity-protocol`,
  `hdp-core-py`, `py-ucan`) in temporary directories outside the repository.
- Did not infer capabilities from names or secondary summaries. Claims are explicitly attributed
  to the source; unverified items are recorded as `UNKNOWN`.
- N02 did not modify `DECISIONS.md`; the complete `UNKNOWN` list for the orchestrator is in
  `src/delegbench/adapters/COVERAGE.md` under "UNKNOWNs for DECISIONS.md".

## Quick summary

| System | Strategy | Key reason |
|---|---|---|
| VDAP (ours) | own reference implementation | N07 implements from `MASTER_PROMPT.md` §7; stub only today |
| AIP | reimplement (AIP-style) | prompt/`aip_reimpl` path; `agent-identity-protocol 0.6.0` exists as reference |
| CAPMAS | skip | anonymized code accessible but no license; CUDA/PyTorch semantic pipeline; no adapter dir |
| CapWeave | wrap | PyPI `capweave 0.1.1`, MIT, imports on 3.12 |
| A1 | reimplement | PyPI `a1-ai` 404; `a1identity` is HTTP client to external gateway |
| HDP | skip | provenance-only, explicitly not an authorization protocol |
| SentinelAgent | skip | paper claims open-source Python but no repo/package found; no license |
| AuTHENA | skip | source release pending institutional authorization |
| Biscuit | wrap (N08) | maintained `biscuit-python 0.5.0`, cp312 wheels, Apache-2.0 repo license |
| UCAN | skip (N08 fallback only) | `py-ucan 1.0.0` conflicts with repo `cryptography>=44`; dead repo URL; spec compat unknown |
| Macaroons | wrap (N08) | `pymacaroons 0.13.0` MIT, imports on 3.12 |
| RFC 8693 | reimplement (N08) | standard only; no reference implementation; needs STS round trip per hop |

## System notes

- [VDAP (ours)](vdap.md)
- [AIP](aip.md)
- [CAPMAS](capmas.md)
- [CapWeave](capweave.md)
- [A1](a1.md)
- [HDP](hdp.md)
- [SentinelAgent](sentinelagent.md)
- [AuTHENA](authena.md)
- [Biscuit](biscuit.md)
- [UCAN](ucan.md)
- [Macaroons](macaroons.md)
- [RFC 8693](rfc8693.md)

## Explicit PyPI requirement

- `capweave`: **0.1.1** (MIT, `Requires-Python >=3.10`, uploaded 2026-12-18).
- `a1-ai`: **not found on PyPI** (JSON 404). The actual Python package is `a1identity 2.8.0`;
  npm has `a1-ai 2.8.0` (JS/TS).
