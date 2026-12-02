# AIP-style competitor adapter (faithful minimal reimplementation)

Marked reimplementation (`reimplementation: true`, version `0.6.0-reimpl`) of
the AIP draft-02 **JWT-chain** behavior, built from the public
`sunilp/aip` reference implementation as behavioral documentation. The
`agent-identity-protocol` package is not imported or added as a dependency.
PyJWT (`EdDSA`) and `cryptography` Ed25519 provide all crypto.

## Reproduced behavior

- Ed25519 agent identities derived deterministically from the benchmark seed
  (in-memory simulation keys).
- JWT delegation chain: one JWS link per hop joined with `~`, header
  `alg=EdDSA, typ=aip-link+jwt`, root link signed by the root issuer key,
  later links signed by the previous link's `cnf` holder key, `prev` claim
  containing base64url SHA-256 of the previous link segment, `iss`/`sub`
  continuity, and `cnf.jwk` OKP Ed25519 holder key on every link.
- Structural V3-V6 walk: root `aip_tools`/`exp`/`aip_max_depth` required,
  non-empty tools/domains, root depth check, non-empty per-link delegation
  context (`aip_ctx`), tool widening rejection using prefix `*` covers,
  domain subset, budget ceiling narrowing, expiry narrowing and expiry check,
  principal substitution rejection, and leaf tool authorization.
- Legacy compact JWT and Biscuit/Datalog chained mode are not used; the
  reference's draft-02 JWT-chain is the modeled behavior.
- Deterministic `jti` values and deterministic EdDSA signatures make runs
  byte-deterministic.

## Benchmark scope mapping

AIP scopes are flat strings with prefix wildcards. DelegBench's
resource/action/caveat lattice is mapped into `aip_tools` entries
(`<action>:<resource-prefix>*`, plus sentinel tools) and a signed companion
`aip_bench` claim carrying the exact benchmark scope descriptor. The wrapper
enforces the exact benchmark subset/request lattice locally in addition to the
AIP structural walk. `aip_budget_cents` mirrors numeric `max_amount` caveats
when present. This mapping layer is an adapter accommodation, not part of the
AIP wire specification.

## Capabilities

| Capability | Claimed | Notes |
|---|---|---|
| `ATTENUATION` | yes | tool/expiry/budget/domain narrowing enforced structurally and locally |
| `CHAIN_BINDING` | yes | `prev` hash, issuer/subject continuity, `cnf` key-signed links |
| `OFFLINE_VERIFY` | yes | local Ed25519 JWT chain verification (caller resolves root binding) |
| `REVOCATION` | no | V7 revocation is not implemented in the reference JWT chain; `revoke()` is a no-op |
| `POP` | no | JWT-chain invocation has no endpoint proof-of-possession; `cnf` binds holder keys for delegation only |
| `REPLAY_PROTECTION` | no | no replay cache/nonce consumption in JWT-chain authorization |
| `PQC` | no | Ed25519 only; suite names accepted as metadata |
| `AGGREGATE_POLICY` | no | Biscuit/Datalog mode omitted |
| `DOWNGRADE_PROTECTION` | no | no PQC/suite negotiation |

`Token.suite` is always `"ed25519"`. Known reference limits are kept honest:
the JWT verifier does not bind the `cnf` key to the `sub` identifier, and V7
revocation is absent.

## Reason codes

`REASON_CODES`: `allowed`, `not_setup`, `malformed_token`,
`invalid_signature`, `chain_binding_failed`, `attenuation_failed`,
`depth_exceeded`, `expired`, `out_of_scope`.
Every code is exercised by `tests/competitors/test_aip_reimpl.py` and the
shared conformance suite.

## Omitted behavior

Biscuit-based `ChainedToken`, canonical Datalog `SimplePolicy` block emission,
MCP/A2A middleware, legacy compact-token issuance, V7 revocation, `cnf`/`sub`
identity binding checks, audience/principal enforcement beyond the
`aip_principal` substitution rule, gateway/network services, and PQC.
