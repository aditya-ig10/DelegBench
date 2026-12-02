# A1 competitor adapter (faithful minimal reimplementation)

This adapter is a marked reimplementation (`reimplementation: true`, version
`2.8.0-reimpl`) of the minimum authorization path specified in
`spec/A1-PROTOCOL.md` v2.8.0. The Python `a1identity` package is only an HTTP
client for the external Rust gateway and is not imported. Ed25519 signatures
use `cryptography`; there are no shared secrets and no gateway/Redis/Postgres.

## Reproduced behavior

- `DelegationCert` fields and JSON wire format: version, delegator/delegate
  Ed25519 keys, scope root/proof, 16-byte nonce, `issued_at`,
  `expiration_unix`, `max_depth`, extensions commitment, 64-byte signature.
- Domain-separated certificate signature pre-image and certificate
  fingerprint; chain fingerprint accumulator.
- `DyoloChain` root anchoring (`cert[0].delegator_pk == principal_pk`),
  per-hop `delegator_pk == previous.delegate_pk`, terminal
  `delegate_pk == holder` binding, structural validity (`issued_at <
  expiration_unix`), temporal narrowing, depth limit, duplicate/global nonce
  replay rejection and fingerprint revocation.
- `NarrowingMatrix` bit assignment and mandatory `(parent & child) == child`
  subset check for each hop, in addition to the benchmark scope subset lattice.
- Verification order follows §9.2: chain/root checks, signatures, certificate
  structural/expiry/depth/nonce/revocation checks, scope subset, terminal agent
  binding, request scope, then nonce consumption before allowing.
- Deterministic in-memory Ed25519 identities derived from the benchmark seed.

## Deviations and omitted behavior (honest limits)

- **Hash primitive**: `blake3` is not a repository dependency, so
  domain-separated BLAKE3 derive-key is replaced by keyed BLAKE2b
  (`hashlib.blake2b`, vetted stdlib) with the same domain strings. Wires are
  therefore not interoperable with a BLAKE3 A1 implementation.
- **SubScopeProof**: instead of Merkle proof nodes over an enumerated intent
  tree, the proof is a deterministic scope-commitment proof carrying the
  benchmark scope descriptor and NarrowingMatrix; the commitment still equals
  `scope_root` and is signed by the cert. Intent scope membership is checked
  against that signed descriptor, and the IntentHash is still computed and
  included in the chain fingerprint. Full Merkle intent-tree proofs and
  `MerkleProof` wire structure are not reproduced.
- **Time**: A1's `issued_at`/`expiration_unix` are integer seconds. This adapter
  uses the deterministic simulation issued time `0` and maps benchmark
  `expires_at` with integer floor (plus the benchmark scope lattice's exact
  half-open expiry check); `expires_at=None` maps to a large finite horizon.
  `DRIFT_TOLERANCE` is effectively zero to match benchmark expiry semantics.
- **Nonce single-use**: as specified, all cert nonces are consumed on the first
  successful authorization; a chain is therefore single-use in this
  reimplementation. Subsequent invocations are denied `replay_detected`.
- **Omitted**: hybrid ML-DSA/PQ signature path and algorithm negotiation (C8/
  C9/C10), CBOR encoding, `VerifiedToken` HMAC receipts, batch verification,
  `DyoloPassport` storage, gateway HTTP service, Redis/Postgres, SIEM audit
  export, and any claim of PQC or downgrade protection.
- **Revocation**: fingerprint revocation set is local to the adapter instance
  (no external RevocationStore).

## Capabilities

| Capability | Claimed | Notes |
|---|---|---|
| `ATTENUATION` | yes | strict scope/NarrowingMatrix subset at issuance and verification |
| `CHAIN_BINDING` | yes | Ed25519 linkage, scope proof parent root, terminal holder binding, chain fingerprint |
| `OFFLINE_VERIFY` | yes | fully local signature/chain verification |
| `REVOCATION` | yes | cert-fingerprint revocation set (ancestor fingerprint cascades via chain checks) |
| `REPLAY_PROTECTION` | yes | spec nonce store; single-use chain (see above) |
| `POP` | no | no separate proof-of-possession of endpoint key; binding is terminal `delegate_pk` |
| `PQC` | no | hybrid path omitted; Ed25519 only, all suites accepted as metadata |
| `AGGREGATE_POLICY` | no | not implemented |
| `DOWNGRADE_PROTECTION` | no | no hybrid/PQ algorithm negotiation |

`Token.suite` is always `"ed25519"`; requested suite names are accepted only
for harness compatibility. Keys are in memory and simulation-only.

## Reason codes

`REASON_CODES`: `allowed`, `not_setup`, `malformed_token`,
`invalid_signature`, `chain_binding_failed`, `attenuation_failed`,
`depth_exceeded`, `expired`, `revoked`, `replay_detected`, `out_of_scope`.
Every code is exercised by `tests/competitors/test_a1.py`; shared conformance
also covers the common paths.
