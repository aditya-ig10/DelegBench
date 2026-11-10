# Competitor and Prior-Art Coverage (N02)

Research snapshot: **2026-12-26**. Scope: VDAP-related prior art listed in `MASTER_PROMPT.md` N02.
Evidence is linked below; detailed per-system notes live in `docs/coverage/`.

Method: primary papers/specs, upstream repositories, PyPI JSON metadata, and package imports in a
clean Python 3.12 virtualenv. Claims are marked as claims; no competitor behavior was inferred
without a source. Entries that could not be established are marked `UNKNOWN` and collected under
[UNKNOWNs for DECISIONS.md](#unknowns-for-decisionmd). N02 does not own `DECISIONS.md`; the
orchestrator must append the listed entries.

## Coverage table

| name | source URL | code available | license | capabilities claimed | adapter strategy (wrap \| reimplement \| skip) | risks |
|---|---|---|---|---|---|---|---|
| **VDAP (ours)** | Local design: `MASTER_PROMPT.md` §7; stub `src/delegbench/adapters/vdap/.gitkeep` | No runnable code yet; only stub (N07 implements reference adapter) | `UNKNOWN` (no repository `LICENSE`; `pyproject.toml` has no license field) | Ordered chain of signed links; scope attenuation; `parent_hash` chain binding; expiry/depth/loop guard; PoP binding `(token_digest, method, resource, args_hash, nonce, ts)`; persisted replay cache; signed revocation epoch list; suite allow-list/downgrade protection; PQC suites; precise `reason_code` per verification step + trace (§7) | `reimplement` (own reference implementation; not a competitor reimplementation) | Not yet implemented; depends on N03/N04/N06; repository license `UNKNOWN`; must not import oracle or other adapters |
| **AIP** | <https://arxiv.org/abs/2603.24775><br><https://datatracker.ietf.org/doc/draft-prakash-aip/><br><https://github.com/sunilp/aip><br><https://pypi.org/pypi/agent-identity-protocol/json> | Yes: `agent-identity-protocol` **0.6.0** (2026-10-10), `aip-agents` 0.2.2; installed/imported in Python 3.12 (`aip_token`, `aip_core`, `aip_mcp`, `aip_a2a`; import name is not `aip`) | Apache-2.0 | Verifiable identity and scoped delegation across MCP/A2A; Ed25519 identity + chained tokens (JWT/compact and Biscuit modes); holder-attenuable scopes/budgets/TTL/max_depth; chain verification with audience/expiry/depth checks; public-key verification and Datalog policies (Biscuit mode); MCP/A2A middleware | `reimplement` (AIP-style reimplementation per `aip_reimpl/` and prompt; set `reimplementation: true`, README must list reproduced vs omitted behavior) | Real package exists, so reimplementation may drift; README-known limits: JWT verifier does not bind `cnf` key to `sub` and V7 revocation is not implemented (Biscuit chains unaffected); must not claim omitted features; package depends on `biscuit-python`/`pyjwt` |
| **CAPMAS** | <https://arxiv.org/abs/2609.06500><br><https://anonymous.4open.science/r/CAPMAS/README.md> | Yes, via anonymized repo (README, `environment.yml`, `requirements.txt` accessible); no PyPI package; not installed/run here (pinned Python 3.11/CUDA 12.4 stack) | `UNKNOWN` (no `LICENSE`/`LICENSE.md` file in repo; README has no license statement); paper is arXiv preprint | Offline, tamper-evident Macaroon delegation with monotonic privilege reduction; contrastive-learning semantic scoping chooses at most `k` privileges from a natural-language query; prototype uses `pymacaroons`; paper claims ~90% privilege capture on ASTRA/XLAM in <20 ms and >30x delegation speedup vs RFC 8693 | `skip` (no adapter directory; N08 Macaroon baseline covers only the token chain, not semantic scoping) | Code license `UNKNOWN`; anonymous URL may expire; requires Python 3.11/CUDA/PyTorch for semantic pipeline; learned scoping is model-dependent/non-deterministic; outside N11-owned directories |
| **CapWeave** | <https://github.com/sushovan-gh/cap-weave><br><https://pypi.org/pypi/capweave/json> | Yes: PyPI `capweave` **0.1.1** (2026-12-18); installed/imported in Python 3.12; pure-Python package (`crypto`, `pep`, `policy`, `revocation`, `tokens`) | MIT | Ed25519 signature-chained offline tokens (`CapabilityToken.attenuate()`/`fan_out()`); holder-of-key PoP; blinded caveat commitments; CISA separation-of-duties roles (`orchestrator`/`reader`/`actuator`); monotonic scope meet-semilattice; split-safe DAG fan-out budgets (`BudgetSplitManifest`); O(depth) subtree cascade revocation via signed RELs; PEPs and hash-chained audit logs; in-repo paper `paper/main.tex`/`paper/main.pdf` | `wrap` (pin `capweave==0.1.1`; wrap token chain and `PolicyEnforcementPoint`) | Very new 0.1.1, single author, API may change; role/SOD mapping can cause benchmark false denials; `Scope.is_subset_of()` requires `child.max_depth < parent.max_depth` (strict), so wrapper must map depth carefully; blinded caveats require out-of-band disclosures; PoP freshness window 30 s; DOI resolver returned 403 to automated fetch |
| **A1** | <https://github.com/dyologician/a1><br><https://pypi.org/pypi/a1identity/json><br><https://registry.npmjs.org/a1-ai> | Yes: Rust gateway/CLI repo + Python SDK `a1identity` **2.8.0** (2026-05-17) + npm `a1-ai` **2.8.0**; Python package imported on 3.12, but it is an HTTP client requiring a gateway (gateway not exercised). **PyPI `a1-ai` JSON is 404**; PyPI `a1` is also 404 | MIT OR Apache-2.0 (dual `LICENSE-MIT`/`LICENSE-APACHE` verified; GitHub API reports `NOASSERTION`) | A1 Passport; Ed25519/DyoloIdentity chain of custody; 256-bit `NarrowingMatrix` capability bitmask enforcing strict subset delegation; `DelegationCert` with nonce/expiry/max-depth/scope proof; ProvableReceipt; normative `spec/A1-PROTOCOL.md` v2.8.0 claims offline verification, no shared secrets, and hybrid ML-DSA wire-format path; gateway uses Redis (nonce/revocation) and Postgres | `reimplement` (minimum faithful subset from `spec/A1-PROTOCOL.md`/docs; set `reimplementation: true` and list reproduced/omitted behavior) | `a1-ai` is not a PyPI package (PyPI README's `pip install a1` also 404s); Python SDK has no local verification/crypto, only gateway HTTP calls; gateway needs Docker + Redis + Postgres and Rust build (3–10 min); no external paper located; must not claim full spec/PQC support beyond what is reproduced |
| **HDP** | <https://arxiv.org/abs/2604.04522><br><https://datatracker.ietf.org/doc/draft-helixar-hdp-agentic-delegation/><br><https://github.com/Helixar-AI/HDP><br><https://pypi.org/pypi/hdp-core-py/json> | Yes: PyPI `hdp-core-py` **0.1.0** (2026-12-04); installed/imported on Python 3.12 (`hdp_core`); repo also has npm package (per README/PyPI metadata) | Apache-2.0 | Cryptographic chain-of-custody/provenance records for human delegation and agent activity; Ed25519 signing; offline verification with no network/registry lookup; JCS canonicalization (`jcs==0.3.0`); Python API `TrustedKey`, `generate_key_pair`, `sign_root`, `sign_hop`, `verify_token`; explicitly **not** an authorization protocol/capability/access token/credential | `skip` (provenance-audit protocol, not an authorization/allow-deny system; no adapter directory) | Not comparable as an enforcement baseline; `hdp-core-py` description covers protocol versions 0.1/0.2 while the IETF draft is `-04` (interop/version alignment `UNKNOWN`); hard pins (`cryptography==51.0.0`, conflicting with repo lock 51.0.1 if wrapped); valid token proves integrity, not consent or access rights |
| **SentinelAgent** | <https://arxiv.org/abs/2604.02767> | `UNKNOWN`: paper claims open-source Python 3.12 (DAS prototype, TLA+ spec, NLI fine-tuning, 516 DelegationBench v4 scenarios) but no repository/package URL found; `sentinelagent` PyPI 404; PyPI `sentinel-agent` 0.1.8 is an unrelated AI testing tool | `UNKNOWN` for code; paper is arXiv preprint (arXiv perpetual non-exclusive license) | Intent-verified delegation chains for federal multi-agent systems: Delegation Authority Service, seven design properties (P1–P7), three-point verification lifecycle with NLI intent verification plus manifest/API and output checks; TLA+ model-checked invariants; sentence-transformers NLI; paper claims 516 scenarios, 88.3% malicious TPR / 0% benign FPR for fine-tuned NLI, ~20 ms overhead | `skip` (no locatable code/package; not in adapter directories; probabilistic NLI artifact) | No code URL/license/install; claimed open-source code not locatable; unrelated PyPI `sentinel-agent` and arXiv:2505.24201 (graph anomaly detection) must not be conflated; NLI requires external model weights (`all-MiniLM-L6-v2`, `cross-encoder/nli-MiniLM2-L6-H768`); preprint, not peer-reviewed |
| **AuTHENA** | <https://arxiv.org/abs/2612.19981><br><https://eprint.iacr.org/2026/3349> | No: paper's Artifact Availability says "We will release the source code once our institution authorizes its release, which is pending." No repo/package URL found; language/install `UNKNOWN` | Code license `UNKNOWN`; paper arXiv perpetual non-exclusive license | Verifiable identity, delegation, and mandates for autonomous agents: four-step framework; no long-lived agent keys; short-lived OAuth 2.0 scope tokens with machine-readable verifiable scope bound to user and operator; holder-of-key; optional ZK variant; delegation rules with no scope inflation and cascade revocation; action-bound human consent; status-list/revocation-based checks | `skip` (no released code; not in adapter directories) | Institutional release pending; no code/license/install; complex OAuth 2.0 + attestation/status-list (+ optional ZK) design would require substantial reimplementation; paper-only evidence |
| **Biscuit** | <https://github.com/eclipse-biscuit/biscuit><br><https://github.com/eclipse-biscuit/biscuit-python><br><https://pypi.org/pypi/biscuit-python/json><br><https://python.biscuitsec.org/> | Yes: PyPI `biscuit-python` **0.5.0** (2026-12-22); cp312 wheels present; installed/imported on Python 3.12 (`biscuit_auth`); binding to Rust `biscuit-auth 7.1.0` | Apache-2.0 (repo `LICENSE` verified; PyPI metadata fields for license/requires_python deps are `None`) | Delegated, decentralized, capabilities-based authorization tokens; create/attenuate/inspect/authorize tokens; Datalog-based checks; Python binding support listed for Biscuit v3.3 features including scopes, `check all`, bitwise operations, snapshots, and partial third-party blocks | `wrap` (N08 baseline; pin `biscuit-python==0.5.0`) | Very new binding; PyPI metadata missing license/requires_python/requires_dist; relies on platform Rust wheels; third-party blocks only partial in Python; needs correct Datalog caveat mapping to benchmark scopes |
| **UCAN** | <https://github.com/ucan-wg/spec><br><https://pypi.org/pypi/py-ucan/json><br><https://ucan.xyz/> | Yes, `py-ucan` **1.0.0** (2024-08-09); installed/imported on Python 3.12 (`ucan`); PyPI-declared repo URL returns HTTP 404; spec is v1.0.0 | Spec: Community Specification License 1.0; sample/reference code: MIT; `py-ucan` sdist contains MIT `LICENSE` (PyPI metadata license field is `None`) | User Controlled Authorization Network: public-key verifiable, delegable, expressive, extensible capabilities; decentralized identifiers (DIDs); late-bound certificate chains; delegation/invocation/promise/revocation subspecs; local-first/offline self-verifiability | `skip` (N08 uses maintained Biscuit binding; no UCAN adapter directory; fallback only) | `py-ucan` pins `cryptography<44`, conflicting with this repo's `cryptography>=44.0.0` (lock 51.0.1); 2024 release vs current spec v1.0.0; repository URL dead (404); PyPI metadata license missing; spec compatibility `UNKNOWN` |
| **Macaroons** | <https://research.google/pubs/macaroons-cookies-with-contextual-caveats-for-decentralized-authorization-in-the-cloud/><br><https://github.com/ecordell/pymacaroons><br><https://pypi.org/pypi/pymacaroons/json><br><https://github.com/rescrv/libmacaroons> | Yes: PyPI `pymacaroons` **0.13.0** (2018-02-21); installed/imported on Python 3.12; C `libmacaroons` also exists | pymacaroons: MIT; libmacaroons: BSD-3-Clause; paper: no code license (research publication) | Decentralized authorization credentials with contextual caveats; caveats can be appended to restrict privileges; offline delegation/attenuation/verification; caveat-based bearer credentials; NDSS 2014 paper | `wrap` (N08 baseline via `pymacaroons`) | Old release (2018), no `requires_python`, pins `PyNaCl>=1.1.2,<2.0` and `six>=1.8.0`; verifier holds root HMAC secret; caveat expressiveness is limited compared with Datalog/capability systems; library does not implement CAPMAS's semantic scoping |
| **RFC 8693** | <https://www.rfc-editor.org/rfc/rfc8693.html><br><https://www.rfc-editor.org/info/rfc8693> | No reference implementation in the RFC; no canonical Python package; N08 implements a JWT token-exchange baseline | IETF Trust/BCP 78 document terms; RFC code license N/A | OAuth 2.0 Token Exchange: STS request/response using HTTP+JSON; token-exchange grant type; subject/actor token exchange with delegation vs impersonation semantics; `act`/`sub` claims in JWT profiles; requires authorization-server round trip per exchange/hop | `reimplement` (N08 baseline; set `reimplementation: true` and document simplified claims) | Not an offline capability/attenuation protocol; policy and scope enforcement depend on STS implementation; no built-in chain binding/offline verification; could become a strawman unless scope/attenuation representation is documented; requires a JWT signing implementation |

## PyPI checks (explicit N02 requirement)

| Package | Result | Exact version / evidence |
|---|---|---|
| `capweave` | Found | **0.1.1**, uploaded `2026-12-18T04:28:37Z`, MIT, `Requires-Python >=3.10`, base dep `cryptography>=42.0.0`; JSON `https://pypi.org/pypi/capweave/json` (200); imported in Python 3.12 |
| `a1-ai` | **Not found** | `pypi.org/pypi/a1-ai/json` → **HTTP 404**; `a1` JSON also 404; PyPI project page returned bot "Client Challenge". Real Python package is `a1identity` **2.8.0** (uploaded `2026-05-17T20:26:32Z`, MIT OR Apache-2.0, `Requires-Python >=3.9`, base dep `httpx>=0.27`). Npm `a1-ai` **2.8.0** exists (`https://registry.npmjs.org/a1-ai`, 200), but is JS/TS, not the Python adapter dependency |
| `agent-identity-protocol` | Found (for reference) | **0.6.0**, uploaded `2026-10-10T14:47:55Z`, Apache-2.0, `Requires-Python >=3.10`; `aip-agents` **0.2.2** (2026-05-08) |
| `hdp-core-py` | Found | **0.1.0**, uploaded `2026-12-04T11:34:57Z`, Apache-2.0, `Requires-Python >=3.10`; hard pins `cryptography==51.0.0`, `jcs==0.3.0`, `jsonschema==4.26.0` |
| `biscuit-python` | Found | **0.5.0**, uploaded `2026-12-22T16:26:05Z`; PyPI metadata license/requires_python/requires_dist all `None`; cp312 wheels exist; repo `LICENSE` Apache-2.0 |
| `py-ucan` | Found | **1.0.0**, uploaded `2024-08-09T08:02:57Z`, `Requires-Python >=3.10,<4.0`, license metadata `None`; sdist `LICENSE` MIT; pins `cryptography>=43,<44` |
| `pymacaroons` | Found | **0.13.0**, uploaded `2018-02-21T18:07:47Z`, MIT, no `Requires-Python`; deps `PyNaCl>=1.1.2,<2.0`, `six>=1.8.0` |

## Adapter recommendations for N11

1. **CapWeave — `wrap`.** Pin `capweave==0.1.1`; it imports cleanly on Python 3.12 and matches
   the benchmark's scope/chain/PoP/revocation needs. Map benchmark actions to CapWeave roles and
   scopes explicitly; note `Scope.is_subset_of()` requires `child.max_depth < parent.max_depth`
   (strict decrease), so verify depth mapping against the oracle's depth rules. Keep
   `reimplementation: false`.
2. **A1 — `reimplement`.** Do not treat `a1-ai` as an installable Python dependency (404 on
   PyPI). `a1identity==2.8.0` exists but is only an HTTP client for an external Rust gateway
   (`docker compose` with Redis/Postgres, 3–10 min first build). Reimplement the minimum faithful
   subset from `spec/A1-PROTOCOL.md` (v2.8.0) and docs, set `reimplementation: true`, and write a
   README stating what was and was not reproduced (gateway, Redis/Postgres, hybrid ML-DSA path,
   etc.). Do not claim gateway-level or PQC properties that were not reproduced.
3. **AIP — `reimplement` (AIP-style).** The prompt and existing `aip_reimpl/` directory call for
   an AIP-style reimplementation. Use `agent-identity-protocol==0.6.0` only as a behavioral
   reference/oracle while building `aip_reimpl`; set `reimplementation: true` and list omitted
   behavior. Record the package's known limits (JWT `cnf`/`sub` binding and V7 revocation) in the
   adapter README so differences are not silently presented as full AIP.
4. **Skip** CAPMAS, HDP, SentinelAgent, AuTHENA, and UCAN as benchmark adapters for this wave:
   CAPMAS has no license and a CUDA/PyTorch semantic pipeline; HDP is provenance-only; SentinelAgent
   and AuTHENA have no released code; UCAN is the N08 fallback only and `py-ucan` conflicts with
   this repository's `cryptography` constraint (Biscuit is the maintained Python binding).
5. **N08 baseline reminders:** wrap `biscuit-python==0.5.0` and `pymacaroons==0.13.0`; reimplement
   RFC 8693-style JWT exchange with `reimplementation: true`. Both Python bindings were imported
   successfully in a Python 3.12 test environment.

Package import checks were run in an isolated temporary Python 3.12 environment:
`capweave 0.1.1`, `a1identity 2.8.0` (`a1`), `pymacaroons 0.13.0`, `biscuit-python 0.5.0`
(`biscuit_auth`), `agent-identity-protocol 0.6.0` (`aip_token`, `aip_core`, `aip_mcp`, `aip_a2a`),
`hdp-core-py 0.1.0` (`hdp_core`) and `py-ucan 1.0.0` (`ucan`) imported. `py-ucan` imported with a
Pydantic `frozen` warning; it was tested separately because of its `cryptography<44` pin.

## UNKNOWNs for DECISIONS.md

**Orchestrator action required:** N02 does not own `DECISIONS.md`; append the following entries
verbatim (or with equivalent references to this file).

- **VDAP license** — `UNKNOWN`: no `LICENSE` file in the repository and no `license` field in
  `pyproject.toml`; decide under what license DelegBench/VDAP is released.
- **CAPMAS code license** — `UNKNOWN`: anonymized repo is accessible but contains no
  `LICENSE`/`LICENSE.md` and README states no license; cannot be redistributed or reused until
  clarified.
- **A1 peer-reviewed paper / gateway environment** — `UNKNOWN`: no external paper located (repo
  `spec/A1-PROTOCOL.md` is the normative source); A1 gateway runnability in this benchmark
  environment is `UNKNOWN` because the Docker/Rust/Redis/Postgres stack was not exercised.
- **HDP protocol-version alignment** — `UNKNOWN`: `hdp-core-py 0.1.0` documents support for HDP
  protocol versions 0.1 and 0.2 while the IETF draft is
  `draft-helixar-hdp-agentic-delegation-04`; interoperability/version alignment is `UNKNOWN`.
- **SentinelAgent code availability** — `UNKNOWN`: paper claims open-source Python code (DAS
  prototype, TLA+ spec, NLI fine-tuning script, 516 scenarios) but no repository/package URL was
  found; PyPI `sentinel-agent 0.1.8` is an unrelated AI testing tool, and `sentinelagent` is 404.
- **SentinelAgent code license** — `UNKNOWN`: no repository or license found; paper is an arXiv
  preprint (arXiv non-exclusive license).
- **SentinelAgent install method** — `UNKNOWN`: no package/repo URL found; no install path can be
  recorded.
- **AuTHENA code availability** — `UNKNOWN` / pending: paper says source will be released once
  the institution authorizes release; no repository or package found.
- **AuTHENA code license** — `UNKNOWN`: no released code; paper is an arXiv preprint (arXiv
  non-exclusive license).
- **AuTHENA implementation language and install method** — `UNKNOWN`: no artifact/package
  metadata found.
- **UCAN `py-ucan` spec compatibility** — `UNKNOWN`: `py-ucan 1.0.0` was released 2024-08-09
  while the verified spec README is v1.0.0; exact spec-version compatibility is `UNKNOWN`, and
  the package pins `cryptography<44` (incompatible with this repo's `cryptography>=44.0.0`).
- **CapWeave external publication/DOI verification** — `UNKNOWN`: in-repo paper files
  (`paper/main.tex`, `paper/main.pdf`) are verified, but the cited Zenodo DOI resolver returned
  HTTP 403 to automated checks; peer-review/venue status was not verified. (Adapter itself is
  wrap-able from verified PyPI package.)

## URL verification log

Checked `2026-12-26` with `curl -sL -o /dev/null -w '%{http_code}' -A 'Mozilla/5.0' --max-time 25`
and PyPI JSON/`urllib` where noted; all source URLs below returned **200** unless marked otherwise.

### Cited source URLs (200)

- AIP: `https://arxiv.org/abs/2603.24775`, `https://datatracker.ietf.org/doc/draft-prakash-aip/`, `https://github.com/sunilp/aip`, `https://pypi.org/pypi/agent-identity-protocol/json`
- CAPMAS: `https://arxiv.org/abs/2609.06500`, `https://anonymous.4open.science/r/CAPMAS/README.md`, `https://anonymous.4open.science/r/CAPMAS/environment.yml`, `https://anonymous.4open.science/r/CAPMAS/requirements.txt`
- CapWeave: `https://github.com/sushovan-gh/cap-weave`, `https://pypi.org/pypi/capweave/json`
- A1: `https://github.com/dyologician/a1`, `https://pypi.org/pypi/a1identity/json`, `https://registry.npmjs.org/a1-ai`
- HDP: `https://arxiv.org/abs/2604.04522`, `https://arxiv.org/pdf/2604.04522`, `https://datatracker.ietf.org/doc/draft-helixar-hdp-agentic-delegation/`, `https://github.com/Helixar-AI/HDP`, `https://pypi.org/pypi/hdp-core-py/json`
- SentinelAgent: `https://arxiv.org/abs/2604.02767`
- AuTHENA: `https://arxiv.org/abs/2612.19981`, `https://eprint.iacr.org/2026/3349`
- Biscuit: `https://github.com/eclipse-biscuit/biscuit`, `https://github.com/eclipse-biscuit/biscuit-python`, `https://pypi.org/pypi/biscuit-python/json`, `https://www.biscuitsec.org/`, `https://python.biscuitsec.org/`
- UCAN: `https://github.com/ucan-wg/spec`, `https://pypi.org/pypi/py-ucan/json`, `https://ucan.xyz/`
- Macaroons: `https://research.google/pubs/macaroons-cookies-with-contextual-caveats-for-decentralized-authorization-in-the-cloud/`, `https://github.com/ecordell/pymacaroons`, `https://pypi.org/pypi/pymacaroons/json`, `https://github.com/rescrv/libmacaroons`
- RFC 8693: `https://www.rfc-editor.org/rfc/rfc8693.html`, `https://www.rfc-editor.org/info/rfc8693`
- License/evidence raw files checked 200: `https://raw.githubusercontent.com/Helixar-AI/HDP/main/LICENSE`, `https://raw.githubusercontent.com/dyologician/a1/main/LICENSE-MIT`, `https://raw.githubusercontent.com/dyologician/a1/main/LICENSE-APACHE`, `https://raw.githubusercontent.com/ucan-wg/spec/main/LICENSE`, `https://raw.githubusercontent.com/sunilp/aip/master/LICENSE`, `https://raw.githubusercontent.com/sushovan-gh/cap-weave/main/LICENSE`, `https://raw.githubusercontent.com/eclipse-biscuit/biscuit-python/main/LICENSE`

### Non-200 / bot-blocked checks (not cited as sources)

Paths are shown without hyperlinks because they do not resolve; this is intentional, not a missing check.

- `pypi.org/pypi/a1-ai/json` → **404**; `pypi.org/pypi/a1/json` → **404**
- `pypi.org/pypi/sentinelagent/json` → **404**; `sentinel-agent` → 200 but unrelated package (AI testing tool)
- `pypi.org/pypi/authena/json`, `capmas`, `vdap` → **404**
- `github.com/fileverse/py-ucan` → **404** (PyPI-declared repository URL dead)
- `anonymous.4open.science/r/CAPMAS/LICENSE` and `LICENSE.md` → **404**
- `arxiv.org/html/2604.04522` → **404** (HDP HTML endpoint; abs/PDF work)
- Zenodo DOI `10.5281/zenodo.25366169` and `zenodo.org` record/API endpoints → **403** (automated check blocked)
- PyPI project pages `pypi.org/project/a1-ai/` and `pypi.org/project/a1/` returned HTTP 200 with a
  bot "Client Challenge" body (not treated as evidence; JSON API 404 is the authoritative check)
- `npmjs.com/package/a1-ai` returned 403 to `webfetch`; `registry.npmjs.org/a1-ai` verified 200

## Detailed notes

- [docs/coverage/README.md](../coverage/README.md) — index, method, and summary
- Per-system notes in `docs/coverage/`: `vdap.md`, `aip.md`, `capmas.md`, `capweave.md`,
  `a1.md`, `hdp.md`, `sentinelagent.md`, `authena.md`, `biscuit.md`, `ucan.md`, `macaroons.md`,
  `rfc8693.md`.
