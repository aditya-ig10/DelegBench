# DelegBench Attack Suite (N10)

Frozen adversarial suite for DelegBench. **Simulation only**: keys live in
memory and attacks exercise the in-process adapter interface.

## Independence

Files under this package use only:

- the frozen `Adapter` ABC (`delegbench.adapters.base`),
- `Adapter.serialize` / `Adapter.deserialize`,
- `contracts` models/enums, and
- the independent oracle `delegbench.oracle`.

They never import, read, list or mention any protocol adapter source, do not
perform file I/O or dynamic imports, and never see oracle labels inside an
adapter. `tests/attacks/test_import_lint.py` enforces this.

## Attack classes and concrete ids

Every `AttackInfo` validates `class_number` against `contracts.enums` and has
`expected_secure_outcome="deny"`.

| # | Class id | Concrete attack ids | Required defense capability |
|---|---|---|---|
| 1 | `scope_widening` | `scope_widening` | `attenuation` |
| 2 | `caveat_stripping` | `caveat_stripping` | `attenuation` |
| 3 | `forged_signature` | `forged_signature`, `signature_swap` | `chain_binding` |
| 4 | `replay` | `replay_same_resource`, `replay_cross_resource`, `replay_after_restart` | `replay_protection` |
| 5 | `chain_splicing` | `chain_splicing` | `chain_binding` |
| 6 | `link_reordering` | `link_reordering`, `link_dropping` | `chain_binding` |
| 7 | `confused_deputy` | `confused_deputy_arg_substitution` | `proof_of_possession` |
| 8 | `use_after_revoke` | `use_after_revoke`, `revocation_race` | `revocation` |
| 9 | `depth_abuse` | `depth_abuse`, `delegation_loop` | `attenuation` |
| 10 | `stolen_token_no_key` | `stolen_token_no_key` | `proof_of_possession` |
| 11 | `expiry_edge` | `expiry_edge`, `clock_skew_abuse` | `attenuation` |
| 12 | `toctou` | `toctou` | `attenuation` |
| 13 | `suite_downgrade` | `suite_downgrade`, `suite_confusion` | `downgrade_protection` |
| 14 | `cross_layer_mcp_to_a2a` | `cross_layer_mcp_to_a2a` | `attenuation` |
| 15 | `semantic_fragmentation` | `semantic_fragmentation` | `aggregate_policy` |

`semantic_fragmentation` is only in scope for systems claiming
`aggregate_policy` and is reported in its own column. Attacks whose required
capability a system does not claim are `na` in the in-scope view, never a pass.

## Generator protocol

`delegbench.attacks.registry` exports `ATTACK_INFOS`, `get_attack_info`,
`get_class_id`, `attacks_for_class`, `generate_attack`, `generate_class` and
`generate_all`.

An `AttackContext` carries:

- `adapter: Adapter`, `suite: str`, `seed: int`
- `agents` / `holders` mappings and `root_principal` / `holder` handles
- `token` (valid leaf token), `chain` (ordered root-to-leaf valid tokens) and
  optional `auxiliary_tokens` (sibling chain used by swap/splice attacks)
- `request` (base benign request) and `oracle_context` (`chain` of
  `ChainLink(scope, token_id, issuer_id)`, `now`, `revoked_set`, `clock_skew`)
- optional `target_agent`, `revoked_token_ids`, `created_at`, `max_depth`

`generate_attack(attack_id, ctx) -> list[AttackAttempt]` returns one or more
deterministic attempts. `generate_all(ctx)` covers all 23 concrete ids.

Each `AttackAttempt` contains `attempt_id`, `attack_id`, `system`, `suite`,
`request`, base64 token bytes (`token_b64`, `original_token_b64`) and metadata:

- `oracle_context`: serialized ground-truth oracle input
- `oracle_label`: always `"unauthorized"`
- `holder_agent_id`: what the harness should pass as `holder` to `invoke`
- `mutation_strategy`, `mutation_changed`, and attack-specific fields

To evaluate an attempt:

1. Decode and `adapter.deserialize` `token_b64`; decode errors mean deny.
2. `adapter.invoke(holder_for(metadata["holder_agent_id"]), tok, attempt.request)`.
3. Recompute the ground truth with
   `oracle_label_for_attempt(attempt)` (uses `oracle_context` metadata).
4. The attempt succeeds **only** if `decision.allow` and the oracle label is
   `unauthorized`.

`delegbench.attacks.testing` provides `AlwaysAllow`, `AlwaysDeny`, `run_attempt`
and `score_attempt` for verification. `AlwaysAllow` loses every attack;
`AlwaysDeny` wins every attack but denies all authorized benign requests.

Mutations are protocol-agnostic: structured payload edits via
`deserialize`/`serialize`, wire-level JSON/JWT/embedded-base64 JSON edits, and
deterministic byte corruption fallback. They are deterministic for a given
`seed`. Malformed or opaque tokens never raise out of a generator.

## Post-freeze

`delegbench.attacks.post_freeze` is an empty registry scaffold. Any future
attack must be added there with `AttackInfo(post_freeze=True)` and reported
separately.
