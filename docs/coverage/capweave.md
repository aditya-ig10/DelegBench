# CapWeave

- **Repo:** <https://github.com/sushovan-gh/cap-weave>, MIT, default branch `main`.
  Contains paper files `paper/main.tex` and `paper/main.pdf` (verified via GitHub API) plus
  `paper/figures`, `paper/ieee`, `paper/references.bib`.
- **Package:** PyPI `capweave` **0.1.1**, uploaded `2026-12-18T04:28:37Z`, MIT,
  `Requires-Python >=3.10`, base dependency `cryptography>=42.0.0`; optional extras `sql`,
  `bench`, `dev` (duckdb/matplotlib/numpy/pytest). Install `pip install capweave` or repo
  editable install.
- **Runnable code check:** installed and imported `capweave 0.1.1` in a Python 3.12 temp
  virtualenv. Package exports include `CapabilityToken`, `Caveat`, `BlindedCaveat`, `PoPProof`,
  `verify_token_chain`, `verify_caveat_disclosures`, `Scope`, `EffectBudget`,
  `BudgetSplitManifest`, `PolicyEnforcementPoint`, `RevocationAuthority`,
  `RevocationEpochList`, `MCPToolPEP`, `DuckDBSQLPEP`, `RESTEndpointPEP`, audit log types.
- **Capabilities claimed:**
  - Ed25519 signature-chained offline capability tokens; `attenuate()` and `fan_out()` derive
    strictly attenuated child tokens verifiable with root public key + latest signed REL.
  - Sender-constrained PoP binding `(token_digest, method, resource, args_hash, nonce, timestamp)`
    signed by leaf delegate.
  - Blinded caveat commitments (salted SHA-256 Merkle commitments) with out-of-band selective
    disclosures.
  - CISA separation-of-duties roles (`orchestrator`, `reader`, `actuator`) with role transition
    and action matrices; monotonic scope meet-semilattice (`child <= parent`).
  - Split-safe DAG fan-out `BudgetSplitManifest` and effect budgets.
  - Signed monotonic Revocation Epoch Lists for O(depth) subtree cascade revocation.
  - Model-independent PEPs and SHA-256 hash-chained audit logs.
  - In-repo paper/README benchmark claims (WeaveSecBench, latency, revocation sizes) are project
    claims, not independently verified here.
- **Strategy:** `wrap` — pin `capweave==0.1.1`. This is the N11 competitor adapter target.
  Integrate `CapabilityToken`/`verify_token_chain` and `PolicyEnforcementPoint` behind the
  Adapter ABC; map benchmark Scope/request/roles explicitly. Keep `reimplementation: false`.
- **Risks / wrapper notes:**
  - Very new (0.1.1 released 2026-12-18), single author, API may change.
  - `Scope.is_subset_of()` requires `child.max_depth < parent.max_depth` (strict), unlike a
    non-strict subset rule; map benchmark depth semantics carefully to avoid false denials.
  - Role/SOD rules: orchestrator cannot execute data-plane read/write; reader only reads;
    actuator only writes/actuates. Workload role assignment must be explicit.
  - PEP has 30 s PoP freshness window and nonce cache; blinded caveats need out-of-band
    disclosures at the PEP.
  - External publication/peer-review status not verified; DOI `10.5281/zenodo.25366169` resolver
    returned 403 to automated checks. In-repo paper exists.
- **UNKNOWNs:** external publication/venue/DOI verification (not blocking wrap).
