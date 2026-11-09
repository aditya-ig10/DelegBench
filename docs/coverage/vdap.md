# VDAP (ours)

- **Role:** DelegBench reference protocol (not prior art / not a competitor).
- **Source:** `MASTER_PROMPT.md` §7 "VDAP reference design" and `src/delegbench/adapters/vdap/`.
  No external paper, repo, or package exists.
- **Code availability:** not yet runnable; only `src/delegbench/adapters/vdap/.gitkeep` exists.
  N07 owns the reference implementation (depends on N03, N04, N06).
- **License:** `UNKNOWN` — repository has no `LICENSE` file and `pyproject.toml` has no license
  field.
- **Install:** local package (`uv sync`), no external dependency.
- **Capabilities claimed (§7):**
  - Ordered chain of signed links from root authority to leaf; agent id = hash of public key,
    registry anchored to root.
  - Delegation link fields: `v`, `suite`, `iss`, `sub`, `scope`, `not_before`, `exp`, `depth`,
    `max_depth`, `jti`, `parent_hash`, `aud`, plus signature.
  - Invocation proof signed by leaf holder binding `(token_digest, method, resource, args_hash,
    nonce, ts)`.
  - Gateway pipeline with distinct `reason_code`s: suite allow-list/downgrade, identity,
    `parent_hash` chain binding, scope/time/depth/loop attenuation (own subset check, no oracle
    import), temporal/skew, PoP, persisted replay cache, signed revocation epoch list/subtree
    revocation, final leaf authorization; full `trace` returned.
  - Every PQC suite from the registry.
- **Strategy:** `reimplement` — own reference implementation by N07; not a competitor
  reimplementation. Do not set `reimplementation: true` for ours (reserve that flag for
  competitor reimplementations).
- **Risks:**
  - Not runnable yet (N07 pending).
  - License `UNKNOWN`; needs decision before distribution.
  - Hard boundary rules: cannot import oracle; must implement own scope-subset check.
- **URL checks:** none (local-only).
- **UNKNOWNs:** repository/protocol license.
