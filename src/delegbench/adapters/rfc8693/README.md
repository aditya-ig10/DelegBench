# RFC 8693-style token-exchange adapter

There is no reference implementation in RFC 8693; this adapter is a marked
reimplementation (`reimplementation: true`, adapter version `0.1.0`). It uses
`PyJWT==2.15.1` with EdDSA JWT access tokens and `cryptography` Ed25519 keys.
`Token.suite` is always `"ed25519"`.

## Library/API usage and simulated parts

- Real EdDSA JWTs are minted and verified with `jwt.encode(..., algorithm="EdDSA")`
  and `jwt.decode(..., algorithms=["EdDSA"])` using Ed25519 keys from
  `cryptography.hazmat.primitives.asymmetric.ed25519`.
- `_AuthorizationServer` is an in-memory token-exchange service/STS; there is no
  network token endpoint. `setup(suite, seed)` deterministically derives the AS
  signing key in memory (simulation only, not production key management).
- Delegation is an authorization-server token exchange: the AS checks the parent
  token, holder and scope subset, then mints a fresh JWT with an extended `chain`
  claim and nested `act` actor chain. Widening is rejected at exchange time with
  `ValueError("scope_widening: ...")`; a wrong holder raises `PermissionError`.
- The gateway introspects every presented token online through the AS (`_as.introspect`).
  A token signed by an older/other AS key yields `invalid_signature`.

## Capabilities and suite handling

| Capability | Claimed | Notes |
|---|---|---|
| `ATTENUATION` | yes | through AS exchange minting a narrower token |
| `REVOCATION` | yes | online AS revocation set keyed by link JTI |
| `OFFLINE_VERIFY` | no | gateway requires AS introspection/trust state; no offline attenuation |
| `POP`, `REPLAY_PROTECTION`, `PQC`, `CHAIN_BINDING`, `AGGREGATE_POLICY`, `DOWNGRADE_PROTECTION` | no | not implemented |

All requested suites are accepted, but only classical Ed25519 JWT exchange is
performed. The requested suite is echoed in a `delegbench_suite` claim for
metadata; `Token.suite` is `"ed25519"` and no PQC capability is claimed.

## Claims, checks and reason codes

- JWT claims include `iss`, `aud`, `sub`, `jti`, leaf `scope`, full `chain` array
  (index, jti, iss, sub, scope per link), nested `act` actor chain, and an `exp`
  claim when the leaf scope has a finite expiry. PyJWT timestamp verification is
  disabled; the gateway enforces scope expiry with `now < expires_at` using the
  injected `adapter.clock` (default `time.time`), so synthetic clocks work.
- The gateway checks setup, token parsing, online signature introspection, chain
  metadata parsing, revocation of any link JTI, per-link depth, per-link expiry,
  and leaf-scope request containment (resource glob, action, caveats). Request
  audience is not checked (not part of `Scope`); `aud` is a fixed claim.
- `revoke` is restricted to the root authority recorded at root issuance when
  present, and takes a `Token` or JTI string.

Reason codes (`REASON_CODES`): `allowed`, `not_setup`, `malformed_token`,
`invalid_signature`, `revoked`, `depth_exceeded`, `expired`, `out_of_scope`.
There is deliberately no `attenuation_failed`: the AS refuses to mint a widened
chain. Each reason code is exercised by `tests/baselines/test_rfc8693.py`.

## Limitations and assumptions

- No network OAuth endpoints, client authentication, refresh tokens, DPoP,
  proof-of-possession, or replay protection; presented tokens are bearer tokens
  at `invoke` (the `holder` argument is ignored there).
- Revocation is in-memory AS state; tokens/caches outside the AS are not
  notified. Offline JWT signature verification is technically possible with
  Ed25519, but this adapter models online introspection and does not claim
  `OFFLINE_VERIFY` because attenuation/issuance requires the AS exchange.
- The `exp` claim is interoperability metadata only; gateway expiry decisions
  use `Scope.expires_at` and the injected clock.
- In-memory keys/state and deterministic seed derivation are simulation-only;
  not thread-safe. JWT serialization is byte-deterministic for the same seed and
  operation sequence (EdDSA is deterministic and claim construction is ordered).
- See `DECISIONS.md` entries D8.1–D8.6 for recorded assumptions.
