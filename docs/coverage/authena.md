# AuTHENA

- **Paper:** "AuTHENA: Verifiable Identity, Delegation, and Mandates for Autonomous AI Agents",
  Yue Guo, Harish Karthikeyan, Leo de Castro, Antigoni Polychroniadou, Larry Ray Voss,
  Jeremy Wimmer, Brenden Lane, Zack Anderson, Sumitra Ganesh (JPMorgan Chase & Co),
  arXiv:2612.19981v2 (submitted 2026-12-12, updated 2026-12-17),
  <https://arxiv.org/abs/2612.19981>. Paper license: arXiv perpetual non-exclusive license.
- **Cryptology ePrint:** `2026/3349`, <https://eprint.iacr.org/2026/3349> (checked 2026-12-26: 200).
- **Code availability:** **No / pending.** Paper §5.1 "Artifact Availability":
  "We will release the source code once our institution authorizes its release, which is
  pending." No repository URL or package name found in the paper HTML.
- **License:** code `UNKNOWN` (not released); paper arXiv non-exclusive.
- **Implementation language / install method:** `UNKNOWN` (no artifact/package metadata found).
- **Capabilities claimed (paper):**
  - Four-step framework for verifiable identity, delegation, and mandates for autonomous agents.
  - Agents hold no long-lived keys; use short-lived OAuth 2.0 scope tokens with fine-grained,
    machine-readable verifiable scope, bound to user and operator; holder-of-key.
  - Optional ZK variant.
  - Delegation extension (§2.8): no scope inflation, cascade revocation; action-bound consent
    via cryptographic human approval; goals G1–G4.
  - Status list/revocation/attestation components; evaluation on STATE-Bench (paper claims; not
    independently verified here).
- **Strategy:** `skip` — no released code, no license, no package; not in adapter directories.
  Reimplementing would require reconstructing OAuth 2.0 scope tokens/attestation/status-list and
  optional ZK machinery from a preprint alone.
- **Risks:**
  - Institutional source-release pending; code may never become available in this project's
    timeframe.
  - No public artifact means no reproducibility; paper-only claims.
  - Complex stack with OAuth/ZK/status-list dependencies; no language/install guidance.
- **UNKNOWNs:** code availability (pending), code license, implementation language, install
  method, artifact release date.
