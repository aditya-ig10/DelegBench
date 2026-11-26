# Biscuit baseline adapter

Wraps the real `biscuit-python==0.5.0` library (`import biscuit_auth`) with
Ed25519-signed Biscuit tokens, offline verification, append-only blocks and
Datalog authorization. `reimplementation` is `false`, and `Token.suite` is
always `"ed25519"`.

## Library APIs used

- `PrivateKey.from_bytes(seed_bytes, Algorithm.Ed25519)` and `.public_key` for the
  deterministic in-memory root keypair (`biscuit.PrivateKey`, `biscuit.PublicKey`).
- `Biscuit.builder().add_code(...).build(root_key)`, `BlockBuilder.add_code(...)`,
  `parent.append(block)`, `Biscuit.to_bytes()`, `Biscuit.from_bytes(raw, public_key)`
  and `UnverifiedBiscuit.from_bytes(raw)` / `.block_count()` / `.revocation_ids`.
- `AuthorizerBuilder.add_code(...)`, `AuthorizerBuilder.build(token)`,
  `query_all(biscuit.Rule(...))` for reading `db_link` facts, and `.authorize()`
  for the Datalog action policy. Block metadata is stored as a real `db_link`
  Datalog fact with parameters; the authorizer policy compares `db_req_action`
  with `db_grant_action`.

Keys/state are in-memory simulation only. The root key bytes are derived from
`sha256("delegbench-biscuit-v1:{seed}")` for reproducibility, not production use.

## Capabilities and suite handling

| Capability | Claimed | Notes |
|---|---|---|
| `ATTENUATION` | yes | real Biscuit block append with `db_link` fact |
| `OFFLINE_VERIFY` | yes | signature chain verified with root public key; fresh same-seed instance can verify |
| `REVOCATION` | yes | in-memory set checks chain JTIs and native `revocation_ids` |
| `POP`, `REPLAY_PROTECTION`, `PQC`, `CHAIN_BINDING`, `AGGREGATE_POLICY`, `DOWNGRADE_PROTECTION` | no | not implemented |

All suites are accepted, but tokens are Ed25519 classical Biscuit tokens only.
The requested suite is stored as metadata; no PQC suite is used or claimed.

## Checks and reason codes

Delegation verifies the parent with the root public key and appends a real
Biscuit block (it does not reject widening locally). The gateway verifies the
Biscuit signature chain with `Biscuit.from_bytes`, reads all blocks' `db_link`
metadata via the library's Datalog query, checks contiguous link indices,
revocation (any chain JTI or native revocation id in the in-memory revoked set),
attenuation (`is_scope_subset` per adjacent link), per-link depth and expiry
(`now < expires_at` via injected `adapter.clock`, default `time.time`), then runs
the Biscuit Datalog authorizer for the requested action and checks resource glob
and caveats for the leaf scope. Request audience is not evaluated.

Reason codes (`REASON_CODES`): `allowed`, `not_setup`, `malformed_token`,
`invalid_signature`, `revoked`, `attenuation_failed`, `depth_exceeded`,
`expired`, `out_of_scope`. Each is exercised by `tests/baselines/test_biscuit.py`.

## Determinism and library limits

- Logical state, JTIs, chain depths, scopes, decisions and traces are
  deterministic for the same seed and operation sequence. **Raw Biscuit
  serialized bytes are not byte-identical across runs**: `biscuit-python`
  generates a fresh random ephemeral next-keypair when building/appending each
  block and exposes no deterministic RNG hook. The shared conformance suite
  marks only Biscuit `byte_deterministic=False` and still checks logical
  determinism; this is recorded in `DECISIONS.md` D8.5.
- Revocation is verifier-side in-memory state (`revoke` adds the token id and its
  last native revocation id); it is not carried inside the token, so offline
  verification without that state cannot detect revocations.
- Bearer semantics: no holder proof/POP, no replay protection, no audience check.
- Only DelegBench `db_link` metadata and the simple action allow policy are used;
  general Datalog caveat policies, third-party blocks, sealed/encrypted tokens
  and PQC are not exposed. In-memory state is not thread-safe.

See `DECISIONS.md` entries D8.1–D8.6 for recorded assumptions.
