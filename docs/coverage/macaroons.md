# Macaroons

- **Paper:** "Macaroons: Cookies with Contextual Caveats for Decentralized Authorization in the
  Cloud", Arnar Birgisson, Joe Gibbs Politz, Úlfar Erlingsson, Ankur Taly, Michael Vrable,
  Mark Lentczner, NDSS 2014 (Network and Distributed System Security Symposium, Internet
  Society). Source page:
  <https://research.google/pubs/macaroons-cookies-with-contextual-caveats-for-decentralized-authorization-in-the-cloud/>.
- **Reference C implementation:** <https://github.com/rescrv/libmacaroons>, BSD-3-Clause
  (GitHub API license verified), active-ish (pushed 2021-02-25).
- **Python implementation:** <https://github.com/ecordell/pymacaroons>, MIT; PyPI
  `pymacaroons` **0.13.0**, uploaded `2018-02-21T18:07:47Z`, MIT, no `Requires-Python`.
  - Deps: `PyNaCl>=1.1.2,<2.0`, `six>=1.8.0`.
  - Install `pip install pymacaroons`; import `pymacaroons` version 0.13.0 verified in temp
    Python 3.12 virtualenv (and also imported on system Python 3.14); no sign of install failure.
- **Capabilities claimed (paper/library):**
  - Decentralized authorization credentials with contextual caveats; caveats can be securely
    appended to restrict privileges.
  - Offline delegation/attenuation and verification; suitable for distributed authorization
    without returning to the issuer for each attenuation; bearer credential.
  - HMAC-based construction (verifier holds root secret), not public-key chain signatures.
- **Strategy:** `wrap` (N08 baseline via `pymacaroons`) as directed by N08. Use caveat attenuation
  and a verifying service; declare honest `caps()` (e.g., attenuation/offline verify, no public
  key/PQC unless implemented outside library).
- **Risks:**
  - Last PyPI release 0.13.0 from 2018; no `Requires-Python`; old `six` and `PyNaCl<2.0` pins.
  - HMAC root secret must be available to verifier (shared-secret trust model).
  - Caveat language/expressiveness is limited; CAVEAT/JSON mapping to benchmark scope needed.
  - Does not include CAPMAS's contrastive semantic scoping pipeline.
- **UNKNOWNs:** none blocking for wrap; long-term Python support beyond tested 3.12/3.14 is not
  formally declared by package metadata.
