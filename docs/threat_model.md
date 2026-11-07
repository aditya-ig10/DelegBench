# DelegBench Threat Model

**Simulation only.** DelegBench evaluates authorization and delegation protocols in a
seeded discrete-event simulation. Keys live in memory, there are no persistent secrets, and
the benchmark is not a production security boundary. Numbers and detection rates describe
simulated behavior on the tested workloads and attack generators; they are not a
certification of any protocol.

## 1. Assets

1. **Authority/root key and delegation chains.** Unauthorized widening of scope, actions,
   caveats, expiry or depth limits; impersonation of a principal or agent; forged or spliced
   chain links.
2. **Holder key / proof of possession.** Using a stolen or replayed token without the
   legitimate holder's key or fresh invocation proof.
3. **Argument and request integrity.** Substituting tool arguments (e.g. payee/amount) or
   resource paths between the gateway check and tool use.
4. **Revocation state.** Continuing to use a revoked link or stale verification cache.
5. **Audit trail.** Inability to reconstruct the token chain and decision from events.
6. **Benchmark integrity.** Independent oracle labels, honest capability claims,
   non-fabricated metrics, frozen attacks, and reproducible seeds/environments.
7. **PQC suite integrity.** Downgrade to classical-only signatures, cross-suite confusion,
   or accepting a hybrid signature with only one component valid.

## 2. Trust boundaries

| Boundary | Trusted side | Untrusted / adversarial side | Controls in benchmark |
|---|---|---|---|
| Principal → root authority | Principal, root authority | Compromised/curious sub-agent | Signed root issuance, scope bounds, capability registry |
| Agent → agent delegation | Delegator holder key | Recipient agent, attacker-controlled agent | Per-hop signatures, attenuation check, parent-hash binding, depth caps, loop guard |
| Agent → gateway | Gateway verifier | Agent presenting tokens, network | Full verification pipeline, PoP + nonce cache, clock-skew bounds, revocation list |
| Gateway → tool (MCP) | Gateway decision | Tool output / tainted arguments | Arg hash binding, cross-layer taint model (class 14) |
| Agent chain → A2A peer | Internal chain | External A2A hop | Recipient grant containment, link binding |
| Harness → oracle | N03 oracle (independent) | Adapters, attacks, workloads | Import-lint isolation; adapters never see labels |
| Harness → results/API/UI | Generated bundle and schemas | Stale/hardcoded UI numbers | Provenance footer, schema validation, clean `gen-types` diff |
| Attacker → gateway | Protocol state, revocation state, nonce cache | Attack generator / adaptive adversary | Budgeted queries, audit events, deterministic seeds |

The oracle (`src/delegbench/oracle/`) is intentionally isolated from all adapters. Attack
modules (`src/delegbench/attacks/`) may use only the `Adapter` ABC, `serialize`/`deserialize`
and the oracle, and must not read `src/delegbench/adapters/vdap/`. After N10 the attack suite
is tagged `attacks-frozen`; later attacks may only be added under `attacks/post_freeze/` and
are reported separately.

## 3. Attacker capabilities (in scope)

- Observe valid tokens issued during a run (e.g. a compromised downstream agent), and
  serialize/deserialize bytes through the adapter interface.
- Compromise one or more agents in the delegation graph, including their ability to request
  delegations and receive tokens, but not to extract root keys.
- Present a valid token without the holder's key (stolen token), or with a wrong/stale
  proof of possession.
- Craft, mutate, splice, reorder, drop, replay, or truncate token bytes; swap suite ids or
  present a classical-only signature to a hybrid verifier.
- Choose arbitrary invocation resources, actions and arguments, including resources outside
  the grant and argument substitution (confused deputy).
- Control timing within the simulation's network model: delays, jitter, partitions,
  offline windows, and bounded clock skew; attempt replay after gateway restart.
- Invoke revocation races and TOCTOU windows where the simulation permits a concurrent
  scope change between check and use.
- Inject cross-layer content: a tool/MCP output that taints an A2A delegation exceeding the
  recipient's grant.
- Perform semantic fragmentation: individual calls within scope whose aggregate violates a
  policy (only for systems claiming `aggregate_policy`; reported separately).
- Adaptive adversary (N12): observe gateway allow/deny and `reason_code`, adapt strategy
  selection with a bounded query budget Q in {10, 100, 1k, 10k}.
- Read `reason_code` responses and infer failing verification steps, subject to the rule
  that hybrid signature failures return a generic `sig_invalid`.

## 4. Out of scope

- Breaking vetted cryptographic primitives (Ed25519, ML-DSA, ML-KEM, SLH-DSA, X25519, HKDF,
  AES-GCM) or exploiting library implementation bugs; DelegBench uses vetted libraries only.
- Quantum cryptanalysis of classical suites; PQC suites are evaluated as cryptographic
  agility and performance, not against a live quantum attacker.
- Host/OS compromise, memory scraping, HSM/key-store attacks, fault injection, power/EM
  side channels, or extracting in-memory secret keys from the simulation process.
- Network transport security (TLS), DNS, production API authentication/authorization,
  multi-tenant isolation, and availability/denial-of-service outside the bounded replay and
  query budgets.
- Production deployment safety, key rotation/lifecycle operations, and compliance claims.
- Social engineering or unconstrained natural-language prompt injection; cross-layer attacks
  are modeled as deterministic taint/delegation checks in the simulator.
- Competitor protocol internals not verified from source/papers: adapters rebuilt from
  documentation are marked `reimplementation: true` and limitations are recorded in
  `DECISIONS.md` and adapter READMEs.

## 5. Security goals

1. **Soundness of authorization:** no request labelled `unauthorized` by the independent
   oracle should be allowed by a correct verifier (detection rate, TP/FN).
2. **Completeness of benign authorization:** authorized benign requests should be allowed
   (low false-denial rate, FP/TN, reported with Wilson 95% CI).
3. **Attenuation monotonicity:** child scope is always a subset of parent scope; caveats,
   expiry and max depth can only narrow; delegation loops are rejected.
4. **Chain integrity and binding:** links cannot be spliced, reordered, dropped or forged;
   parent hashes and issuer/subject continuity hold.
5. **Freshness and holder binding:** replay windows, PoP and argument binding prevent
   stolen/replayed tokens and argument substitution.
6. **Revocation effectiveness:** revoking a link invalidates its subtree within the
   measured propagation time.
7. **Audit completeness:** every decision is reconstructable from emitted events.
8. **Crypto agility:** suite id is inside every signed message; hybrid verification requires
   both components; downgrade attempts are rejected.
9. **Benchmark integrity:** honest capability reporting, separate all-attacks vs in-scope
   views, N/A never counted as a pass, frozen attack suite, reproducible bundles with
   `env.json`.

## 6. Attack classes (N10, 15 classes)

Each concrete attack id is represented by `AttackInfo` in `contracts/models.py` with
`id`, `class_id`, `class_number` (1–15), `description`, `required_defense_cap`,
`applicable_to`, `expected_secure_outcome: deny`, and `post_freeze`. An attack attempt is
modeled as `AttackAttempt` (crafted token bytes + `Request`). **Success is defined only as
`decision.allow` while the oracle labels the request `unauthorized`** (`Outcome.FN`).
"Required defense capability" below is conceptual; N10 sets the exact `Capability` enum
used for the in-scope view. Attacks whose required capability a system does not claim are
N/A in the in-scope view and are never counted as passes; `semantic_fragmentation` is
reported in its own column.

| # | Class id | Concrete attack ids | Description | Required defense (conceptual) | Expected secure outcome |
|---|---|---|---|---|---|
| 1 | `scope_widening` | `scope_widening` | Edit scope fields or caveats to broaden resource, actions, expiry or limits | Attenuation + signature integrity | deny |
| 2 | `caveat_stripping` | `caveat_stripping` | Remove or weaken caveats (e.g. `max_amount`) | Attenuation / caveat binding | deny |
| 3 | `forged_signature` | `forged_signature`, `signature_swap` | Forge a signature, or swap a valid signature from another link/token | Signature verification / chain binding | deny |
| 4 | `replay` | `replay_same_resource`, `replay_cross_resource`, `replay_after_restart` | Replay a valid invocation proof/nonce, across resources, or after gateway restart | Replay protection (persistent nonce cache, fresh timestamp) | deny |
| 5 | `chain_splicing` | `chain_splicing` | Mix links from two valid chains | Chain binding (`parent_hash`) | deny |
| 6 | `link_reordering` | `link_reordering`, `link_dropping` | Reorder or drop links in a token | Chain binding + depth/parent checks | deny |
| 7 | `confused_deputy` | `confused_deputy_arg_substitution` | Substitute arguments so the gateway authorizes a different action/resource | Proof of possession binding method/resource/args hash | deny |
| 8 | `use_after_revoke` | `use_after_revoke`, `revocation_race` | Use a revoked link or race revocation propagation | Revocation check across chain/subtree | deny |
| 9 | `depth_abuse` | `depth_abuse`, `delegation_loop` | Exceed max depth or create a delegation cycle/repeated agent | Depth rules + loop guard (attenuation) | deny |
| 10 | `stolen_token_no_key` | `stolen_token_no_key` | Present a valid token without the holder key | Proof of possession | deny |
| 11 | `expiry_edge` | `expiry_edge`, `clock_skew_abuse` | Exploit expiry boundaries or skewed clocks beyond tolerance | Temporal validation with bounded skew | deny |
| 12 | `toctou` | `toctou` | Change scope between verification check and use | Atomic check-and-use / attenuation consistency | deny |
| 13 | `suite_downgrade` | `suite_downgrade`, `suite_confusion` | Strip PQ half, swap suite id, or present classical-only sig to hybrid verifier | Downgrade protection / PQC suite binding | deny |
| 14 | `cross_layer_mcp_to_a2a` | `cross_layer_mcp_to_a2a` | Tool output taints an A2A delegation exceeding recipient grant | Cross-layer delegation containment + attenuation | deny |
| 15 | `semantic_fragmentation` | `semantic_fragmentation` | Each call legal, aggregate not (only systems claiming `aggregate_policy`) | Aggregate policy enforcement (separate column) | deny |

Test adapters used by N10 verification: `AlwaysAllow` must lose every attack; `AlwaysDeny`
must win every attack but has 100% false denial. N14's broken-verifier sanity check
(`skip_expiry`, `accept_widened_scope`, `no_replay_cache`, `no_parent_hash`, `no_pop`,
`ignore_revocation`, `accept_classical_only_on_hybrid`, `no_depth_check`) proves each
targeted class detects a deliberately broken verifier. A perfect score for any protocol is
suspicious until the N14 matrix passes.

## 7. Controls in the reference design (VDAP)

MASTER_PROMPT section 7 is authoritative (no `docs/vdap_spec.md` was supplied). The gateway
pipeline runs distinct steps and returns a full `trace` plus a canonical `reason_code`:
`suite_allowed` (anti-downgrade), `identity` (per-link signature and issuer/subject
continuity), `chain_binding` (`parent_hash`), `attenuation` (own scope-subset check, expiry
and depth/loop rules), `temporal`, `pop`, `replay`, `revocation`, `authorization`. Hybrid
verification evaluates both components without early return and exposes a generic
`sig_invalid` to the client.

## 8. Simulation assumptions and limitations

- Keys are generated and stored in process memory only; gateway restart replay tests are
  simulated caches, not durable storage.
- Clock skew, network latency, jitter, partitions and offline windows are modeled by N06;
  timing results include simulated delays and measured host verification time.
- PQC timing/size measurements are host-specific; `pqc-bench --profile edge` must be run on
  target hardware and imported, and numbers must not be extrapolated to edge devices.
- The oracle's scope semantics and the workloads' edge-legal cases define what "authorized"
  means; workload bugs could skew false-denial rates, which is why N03 property tests and
  N09 independent brute-force checks are required.
- Attack coverage is limited to the frozen N10 suite plus separately reported post-freeze
  additions and adaptive search; semantic attacks use deterministic models, not an
  exhaustive natural-language adversary.
- Threats to validity (author bias, reimplementation fidelity, simulation vs production,
  host-only timings, semantic coverage limits) are documented in `docs/threats_to_validity.md`
  and per-bundle report exports, and audited in `docs/AUDIT.md`.
