# CAPMAS

- **Paper:** "CAPMAS: Capability-Based Delegation of Privileges in Multi-Agent Systems",
  Rasmus Moorits Veski (EPFL / Swisscom), Rachid Guerraoui (EPFL), David Froelicher (Swisscom),
  arXiv:2609.06500v2 (v1 2026-09-06; updated 2026-12-09),
  <https://arxiv.org/abs/2609.06500>.
- **Code:** anonymized repository linked in the paper:
  <https://anonymous.4open.science/r/CAPMAS/README.md> (checked 2026-12-26: HTTP 200 and README
  content is retrievable). README says this is the official implementation/experimental
  evaluation.
- **Repo contents visible:** `/demo` (LangGraph, Flask, `pymacaroons`; no semantic scoping),
  `/microbenchmark` (Macaroons vs RFC 8693-style exchange vs CAPMAS-PK), `/semantic_scoping`
  (PyTorch/Hugging Face contrastive-learning retrieval; ASTRA/XLAM datasets),
  `/astra_enterprise_demo`. `environment.yml` requires pinned Python 3.11 / CUDA 12.4;
  `requirements.txt` is visible.
- **Install method:** no PyPI package. README says `conda env create --file environment.yml`,
  `conda activate capmas`, then Jupyter kernel setup. Install not run here (CUDA/Python 3.11
  stack outside repo's Python 3.12 environment).
- **License:** `UNKNOWN` — `/LICENSE` and `/LICENSE.md` both returned HTTP 404;
  README contains no license statement. Paper is an arXiv preprint (arXiv perpetual
  non-exclusive license).
- **Capabilities claimed:**
  - Macaroon-based capability tokens with offline, tamper-evident delegation and monotonic
    privilege reduction.
  - Decouples authentication/delegation enforcement from agent reasoning; token attenuation via
    `pymacaroons`.
  - Contrastive-learning semantic scoping pipeline at the IAM: embeds natural-language queries
    and available privileges, retrieves at most `k` relevant privileges as the root boundary.
  - Prototype/evaluation claims: ~90% perfect privilege capture on ASTRA/XLAM in <20 ms;
    >30x delegation speedup and roughly half the network calls of RFC 8693-style delegation;
    scales to 3,100+ enterprise endpoints.
- **Strategy:** `skip` — no adapter directory; N08 Macaroon baseline covers only the Macaroon
  token chain, not CAPMAS semantic scoping. Reproducing the learned scoping pipeline would add
  a CUDA/PyTorch model dependency and nondeterminism outside the benchmark's adapter scope.
- **Risks:**
  - Code license `UNKNOWN`; anonymous repo URL may expire and is not a stable upstream.
  - Python 3.11/CUDA/PyTorch stack differs from repo's Python 3.12+ requirement.
  - Semantic pipeline is model-dependent/non-deterministic; paper claims not independently
    verified.
- **UNKNOWNs:** CAPMAS code license.
