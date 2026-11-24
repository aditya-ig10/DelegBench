# Macaroon baseline adapter

Wraps the real `pymacaroons==0.13.0` library (`token.suite` is `hmac-sha256`).
`reimplementation` is `false`.

## Library APIs used

- `Macaroon(location, identifier, key)` and `Macaroon.serialize()` /
  `Macaroon.deserialize(raw)` for HMAC-SHA256 token creation and byte round trips.
- `Macaroon.add_first_party_caveat(predicate)` for offline attenuation.
- `Verifier.satisfy_general(predicate)` and `Verifier.verify(macaroon, root_key)` for
  root-key/signature verification.

The root HMAC key is derived in memory from `sha256("delegbench-macaroon-v1:{seed}")`.
Keys are simulated and deterministic for reproducibility, not production secrets.

## Capabilities and suite handling

| Capability | Claimed | Notes |
|---|---|---|
| `ATTENUATION` | yes | real first-party caveat append |
| `OFFLINE_VERIFY` | yes | local HMAC verification and caveat checks |
| `REVOCATION` | yes | in-memory verifier revocation list |
| `POP`, `REPLAY_PROTECTION`, `PQC`, `CHAIN_BINDING`, `AGGREGATE_POLICY`, `DOWNGRADE_PROTECTION` | no | not implemented |

Every requested suite is accepted for interface compatibility, but the protocol is
classical HMAC-SHA256 only: `Token.suite` is always `"hmac-sha256"`, the requested
suite is stored only as metadata, and no PQC protection is claimed.

## Token model and checks

- Root issuance creates a macaroon whose identifier is the root link JTI. Each
  link (root and delegated) is a first-party caveat with the internal metadata
  predicate `delegbench:link:v1:<base64url-json>`, carrying link index, JTI,
  issuer, subject and serialized `Scope`.
- Delegation appends one caveat per hop (real offline attenuation). The gateway
  verifies the HMAC and parses links, then checks all links for revocation,
  attenuation (`is_scope_subset`), depth, expiry and request containment for the
  leaf scope. Expiry uses `now < expires_at` from the injected `adapter.clock`
  (default `time.time`). Request audience is not evaluated (not part of `Scope`).
- `revoke` adds a link JTI (or resolved target token ID) to the in-memory set.
  Revoking a parent denies descendants because every link JTI in the chain is
  checked.

Reason codes (`REASON_CODES`): `allowed`, `not_setup`, `malformed_token`,
`invalid_signature`, `revoked`, `attenuation_failed`, `depth_exceeded`,
`expired`, `out_of_scope`. Each is exercised by `tests/baselines/test_macaroon.py`.

## Limitations and assumptions

- First-party caveats here are bearer credentials: there is no holder binding or
  proof of possession, so anyone holding a serialized token can invoke it.
- No replay protection, nonce cache, or audience verification.
- Revocation is verifier-side state, not embedded in the token; offline
  verification without that state cannot see revocations.
- Caveat metadata is a DelegBench-specific JSON encoding for this simulation,
  not a general interoperable macaroon caveat vocabulary; third-party caveats
  and discharge macaroons are not supported.
- In-memory state only; not thread-safe; deterministic seed-derived keys are for
  simulation. Raw serialization is byte-deterministic for the same seed and
  operation sequence because HMAC and canonical JSON are deterministic.
- See `DECISIONS.md` entries D8.1–D8.6 for recorded protocol assumptions.
