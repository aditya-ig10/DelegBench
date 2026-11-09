# HDP — Human Delegation Provenance

- **Paper:** "HDP: A Lightweight Cryptographic Protocol for Human Delegation Provenance in
  Agentic AI Systems", Asiri Dalugoda, arXiv:2604.04522 (2026-04-06),
  <https://arxiv.org/abs/2604.04522> (PDF endpoint also 200; arXiv HTML endpoint returned 404).
- **Standard:** IETF `draft-helixar-hdp-agentic-delegation` (versions `-00` through `-04`),
  <https://datatracker.ietf.org/doc/draft-helixar-hdp-agentic-delegation/>.
- **Repo:** <https://github.com/Helixar-AI/HDP>, Apache-2.0 (raw `LICENSE` verified), default
  branch `main`, active (pushed 2026-12-16). README notes npm `@helixar_ai/hdp` and Python
  package `hdp-core-py`.
- **Package:** PyPI `hdp-core-py` **0.1.0**, uploaded `2026-12-04T11:34:57Z`, Apache-2.0,
  `Requires-Python >=3.10`, hard pins `cryptography==51.0.0`, `jcs==0.3.0`,
  `jsonschema==4.26.0`. Install `pip install hdp-core-py`.
- **Runnable code check:** installed and imported `hdp-core-py 0.1.0` (`hdp_core`) in a Python
  3.12 temp virtualenv. Exports include `TrustedKey`, `generate_key_pair`, `sign_root`,
  `sign_hop`, `verify_token`, `verify`, `keys`, `algorithms`, `composite`.
- **Capabilities claimed (paper/README/package):**
  - Signed delegation context and agent activity records for audit/custody; Ed25519 signatures;
    JSON canonicalization (`jcs`) and schema validation.
  - Offline verification with no network/registry lookup or shared state; valid token proves the
    signed record is authentic and intact.
  - Package description says it provides Python signing/verification for HDP protocol versions
    `0.1` and `0.2`.
  - README explicitly states: **HDP is not an authorization protocol, capability, access token,
    or credential**; it does not grant access, prove an action occurred, or prove delegate
    consent. Services still need their own access-control system.
- **Strategy:** `skip` — not an authorization/allow-deny enforcement baseline; no adapter
  directory in the repo layout; would not produce meaningful benchmark decisions without
  inventing an external PEP.
- **Risks:**
  - Provenance-only protocol; using it in a decision benchmark would be a category error.
  - Version alignment `UNKNOWN`: Python package description covers HDP `0.1`/`0.2`, while the
    IETF draft is `-04`.
  - Exact pins (`cryptography==51.0.0`) conflict with the repo lock's `cryptography 51.0.1` if
    ever installed into the project environment; would require a deliberate dependency decision.
  - Offline verification still requires trusted public keys out of band.
- **UNKNOWNs:** HDP Python-package ↔ IETF draft protocol-version compatibility.
