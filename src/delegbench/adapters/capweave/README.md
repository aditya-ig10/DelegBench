# CapWeave competitor adapter

Wraps the verified PyPI package `capweave==0.1.1` (`reimplementation: false`,
adapter version `0.1.1`). Ed25519 keys, capability tokens, blinded caveats,
PoP, PEP, split manifests and signed revocation epoch lists are the real
library implementations; the adapter translates DelegBench scopes and requests
into CapWeave's API.

## Library/API usage and mapping

- `capweave.CapabilityToken.mint_root()` / `.attenuate()` create and delegate
  signed Ed25519 chains. `capweave.PolicyEnforcementPoint.authorize()` performs
  chain verification, PoP, role SoD, scope, caveat disclosure, fan-out
  conservation and budget checks. `RevocationAuthority` publishes signed RELs.
- Keys are deterministic in-memory Ed25519 keys derived from the benchmark seed
  (simulation only; no production key management).
- `Scope.resource`/`Scope.actions` are translated into a CapWeave `Scope`.
  CapWeave's resource matcher is less expressive than the benchmark lattice,
  so a conservative pattern approximation is supplied for the PEP while the
  exact benchmark scope is stored in the signed `node_id` metadata and checked
  by the wrapper's local scope lattice (`_scope.py`, independent of the oracle).
- Benchmark actions map to capability names plus CapWeave role action classes:
  READ-only scopes use `READER`; non-read scopes use `ACTUATOR`; mixed scopes
  use `ORCHESTRATOR` with action class `meta` so the benchmark's mixed
  read/write scopes remain expressible while CapWeave's role transition rules
  still hold along delegation edges.
- CapWeave requires `Scope.max_depth` to strictly decrease. Benchmark depth is
  non-strict (`child <= parent`), so link index is subtracted from a large
  offset to encode the benchmark depth cap exactly without false rejects.
- Benchmark caveats become blinded CapWeave caveats (`max_*` -> `lte`,
  `min_*` -> `gte`, otherwise `eq`) with deterministic salts; all committed
  caveats are disclosed to the PEP at invoke. Exact benchmark caveat semantics
  are also enforced locally (including bool/number separation).
- Each delegation uses a `BudgetSplitManifest` with 16 deterministic equal
  allocation slots and a huge root budget so PEP fan-out conservation passes
  for benchmark DAG fan-out; PEP effect `calls` budget remains active.

## Capabilities and suite handling

| Capability | Claimed | Notes |
|---|---|---|
| `ATTENUATION` | yes | delegated via `CapabilityToken.attenuate()` |
| `CHAIN_BINDING` | yes | signed link chain and `prev_link_digest` |
| `POP` | yes | CapWeave `PoPProof` bound to token digest, method, resource, args, nonce, timestamp |
| `REPLAY_PROTECTION` | yes | PEP nonce cache; deterministic per-request nonce |
| `REVOCATION` | yes | signed REL cascade revocation |
| `OFFLINE_VERIFY` | yes | `verify_token_chain` verifies signatures/links without a network |
| `PQC` | no | package is Ed25519-only |
| `AGGREGATE_POLICY` | no | benchmark aggregate policy not mapped; CapWeave budgets are not a benchmark caveat engine |
| `DOWNGRADE_PROTECTION` | no | no PQC suite negotiation |

All requested suite names are accepted for harness compatibility, but only
Ed25519 is implemented and `Token.suite` is `"ed25519"`.

## Reason codes

`REASON_CODES`: `allowed`, `not_setup`, `malformed_token`,
`invalid_signature`, `chain_binding_failed`, `attenuation_failed`,
`depth_exceeded`, `expired`, `revoked`, `pop_invalid`, `replay_detected`,
`out_of_scope`.

CapWeave failure strings are mapped into these benchmark codes (for example
`scope_escalation_forbidden` -> `attenuation_failed`,
`broken_prev_link_digest` -> `chain_binding_failed`,
`revoked_ancestor:*` -> `revoked`, `pop_nonce_replayed` -> `replay_detected`).
Every code is exercised by `tests/competitors/test_capweave.py` and the shared
conformance suite.

## Limitations and assumptions

- CapWeave's `Scope.is_subset_of()` is strict on depth; benchmark depth is
  non-strict, handled by the offset encoding described above.
- Resource matching and exact caveat semantics are enforced by the wrapper's
  local lattice in addition to the library PEP, so CapWeave's PEP sees a
  conservative approximation plus blinded caveats.
- Simulation-only deterministic timestamps (`ISSUED_AT`) and keys; no audit log
  persistence, network services, or PQC.
- CapWeave blinded caveat salts are deterministic from seed/caveat values so
  repeated runs are byte-deterministic; this is simulation convenience, not
  production privacy.
- At most 16 delegations from one parent node (manifest slot limit); exceeding
  it raises `ValueError`.
