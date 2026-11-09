# AIP — Agent Identity Protocol

- **Paper:** "AIP: Agent Identity Protocol for Verifiable Delegation Across MCP and A2A",
  Sunil Prakash, arXiv:2603.24775 (2026-03-25),
  <https://arxiv.org/abs/2603.24775>.
- **Standard:** IETF `draft-prakash-aip-01`,
  <https://datatracker.ietf.org/doc/draft-prakash-aip/> (2026-12-26 checked: 200).
- **Repo:** <https://github.com/sunilp/aip>, Apache-2.0, default branch `master`, active
  (pushed 2026-12-13). Verified raw `LICENSE` is Apache-2.0.
- **Packages:**
  - PyPI `agent-identity-protocol` **0.6.0** (uploaded 2026-10-10, Apache-2.0, Python >=3.10).
    Base deps include `base58>=2.1`, `biscuit-python>=0.4`, `cryptography>=43.0`,
    `httpx>=0.27`, `pydantic>=2.0`, `pyjwt[crypto]>=2.9`. Install: `pip install
    agent-identity-protocol`.
  - PyPI `aip-agents` **0.2.2** (uploaded 2026-05-08, Apache-2.0), framework integrations for
    CrewAI/Google ADK/LangChain.
- **Runnable code check:** installed `agent-identity-protocol 0.6.0` in a Python 3.12 temp
  virtualenv. Importable modules: `aip_token`, `aip_core`, `aip_mcp`, `aip_a2a` (import name is
  not `aip`).
- **Capabilities claimed (README/paper/package):**
  - Ed25519 agent identity, verifiable signed tokens across MCP and A2A.
  - Compact token mode and chained token mode; chained mode uses Biscuit/Datalog policies.
  - Holder-attenuable scopes/budget/TTL/max_depth/audience; each hop can narrow scope, not widen.
  - Full-chain verification (signatures, attenuation, depth, expiry, audience) and MCP/A2A
    middleware helpers (`aip_mcp`, `aip_a2a`).
  - Public-key verification (no shared secret) and DNS-based identity.
  - Paper also claims compact-token verification timing and adversarial rejection results; those
    are paper claims, not independently benchmarked here.
- **Known limitations from README:** JWT verifier does not check that a link's `cnf` key belongs
  to its `sub` identifier, and V7 revocation is not implemented; Biscuit chains are not affected.
- **Strategy:** `reimplement` (AIP-style reimplementation; existing `src/delegbench/adapters/aip_reimpl/`
  and prompt phrase "AIP-style reimplementation"). Mark `reimplementation: true`; use
  `agent-identity-protocol 0.6.0` as reference/oracle while implementing; README must list
  reproduced vs omitted capabilities and known differences.
- **Risks:**
  - Package exists, so a reimplementation can drift from AIP semantics; do not silently fix or
    omit documented limitations without recording it.
  - If chained mode is reproduced, it depends on `biscuit-python`/Datalog behavior and should
    not conflict with the N08 Biscuit adapter.
  - Paper performance/security numbers are claims, not verified benchmark results.
- **UNKNOWNs:** none for source/license/package; reimplementation fidelity is an N11 deliverable
  (must be documented there).
