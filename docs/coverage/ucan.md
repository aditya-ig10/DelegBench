# UCAN

- **Spec:** <https://github.com/ucan-wg/spec>, active (pushed 2026-10-22). README states
  **Version 1.0.0**; defines UCAN delegation, invocation, promise, and revocation
  sub-specifications.
- **Spec license:** repo `LICENSE`: specifications use **Community Specification License 1.0**;
  sample/reference code included in the repo uses **MIT** unless otherwise designated.
- **Website:** <https://ucan.xyz/>.
- **Python implementation:** PyPI `py-ucan` **1.0.0**, uploaded `2024-08-09T08:02:57Z`,
  author Subham Agarwal.
  - PyPI metadata `license`: `None`; sdist contains `LICENSE` = **MIT** (Fileverse, 2024).
  - `Requires-Python >=3.10,<4.0`; classifiers include 3.10–3.12.
  - Deps: `base58>=2.1.1,<3.0.0`, **`cryptography>=43.0.0,<44.0.0`**, `poetry>=1.8.3,<2.0.0`,
    `pydantic>=2.8.2,<3.0.0`, `pyjwt>=2.9.0,<3.0.0`, `typing-extensions>=4.12.2,<5.0.0`.
  - PyPI-declared repository `github.com/fileverse/py-ucan` returned **HTTP 404** (dead repo
    link) while checked 2026-12-26.
  - Install `pip install py-ucan`; import `ucan` verified on Python 3.12 (with a Pydantic
    `frozen` warning). Library exposes `Ucan`, `ResourcePointer`, `Ability`, `Capability`,
    `verify`, plugins, Ed25519 default plugin.
- **Capabilities claimed (spec):**
  - User-Controlled Authorization Network: trustless, local-first, user-originated distributed
    authorization; public-key verifiable, delegable, expressive, openly extensible capabilities;
    DIDs and late-bound certificate chains; offline self-verifiability.
  - Delegation/invocation/revocation/promise sub-specs; UCAN tokens are content-addressed and
    attenuable.
- **Strategy:** `skip` for this wave — N08 uses the maintained Biscuit Python binding, no UCAN
  adapter directory exists, and `py-ucan` is not currently compatible with this repository's
  `cryptography>=44.0.0` constraint (lock currently resolves `cryptography 51.0.1`). If N08 later
  needs the UCAN fallback, either resolve the dependency conflict/verify `py-ucan` against spec
  v1.0.0 or reimplement the required subset from the spec and flag it.
- **Risks:**
  - `cryptography<44` pin conflicts with repo `cryptography>=44.0.0`; installing `py-ucan` would
    require a project dependency change.
  - `py-ucan 1.0.0` is from 2024 while spec README is v1.0.0 (2026); spec compliance `UNKNOWN`.
  - Upstream repo URL 404; PyPI metadata license missing (MIT only confirmed from sdist).
- **UNKNOWNs:** `py-ucan 1.0.0` compatibility with UCAN spec v1.0.0; fate/current home of
  py-ucan repository.
