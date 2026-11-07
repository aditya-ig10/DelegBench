# Biscuit

- **Spec / repo:** <https://github.com/eclipse-biscuit/biscuit>, Apache-2.0, default branch
  `main`, active (pushed 2026-12-11). README describes Biscuit as a "delegated, decentralized,
  capabilities based authorization token"; spec `SPECIFICATIONS.md`; v3.3 feature matrix lists
  Python support (scopes, check all, bitwise operations, snapshots, third-party blocks partial).
- **Python repo:** <https://github.com/eclipse-biscuit/biscuit-python>, Apache-2.0 (raw
  `LICENSE` verified; GitHub API license Apache-2.0), active (pushed 2026-12-22).
- **Package:** PyPI `biscuit-python` **0.5.0**, uploaded `2026-12-22T16:26:05Z`.
  - PyPI metadata anomalies: `license`, `requires_python`, `requires_dist` are all `None`;
    classifiers empty.
  - Wheels exist for cp37–cp315 including **cp312** (macOS/Linux/Windows), plus sdist.
  - `Cargo.toml` shows Rust `biscuit-auth = 7.1.0`, `biscuit-parser = 0.3.0`, PyO3 `0.28.2`.
  - Install `pip install biscuit-python`; import name `biscuit_auth`.
- **Runnable code check:** installed `biscuit-python 0.5.0` and imported `biscuit_auth` in a
  Python 3.12 temp virtualenv (success).
- **Docs:** <https://python.biscuitsec.org/>, <https://www.biscuitsec.org/>.
- **Capabilities claimed:**
  - Offline-capable (per docs/README) creation, attenuation, inspection, and authorization of
    delegated/decentralized capability tokens; Datalog policy checks.
  - Python binding supports Biscuit v3.3 features above; Rust core library.
  - Token attenuation/authorization can be exercised in browser/docs per README.
- **Strategy:** `wrap` (N08 baseline). Pin `biscuit-python==0.5.0`; use exported `biscuit_auth`
  API for token creation/attenuation/authorization; declare honest capabilities based on features
  actually exercised (third-party blocks partial).
- **Risks:**
  - Very new binding (2026-12-22); PyPI metadata missing license/requires_python/deps.
  - Native wheel/platform dependency (Rust extension); ensure CI uses available cp312 wheel or
    build toolchain.
  - Datalog caveat mapping to benchmark scopes/requests needs care; third-party blocks only
    partial in Python.
  - Pin `biscuit-python==0.5.0` and record version in `env.json` per project rules.
- **UNKNOWNs:** none blocking for wrap; PyPI metadata fields are absent but repo license and
  cp312 wheel/import were verified.
