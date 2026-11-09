# SentinelAgent

- **Relevant paper:** "SentinelAgent: Intent-Verified Delegation Chains for Securing Federal
  Multi-Agent AI Systems", KrishnaSaiReddy Patil, arXiv:2604.02767v1 (2026-04-03),
  <https://arxiv.org/abs/2604.02767>. Paper license: arXiv perpetual non-exclusive license.
- **Disambiguation (important):**
  - **Not** arXiv:2505.24201, "SentinelAgent: Graph-based Anomaly Detection in Multi-Agent
    Systems" (He Xu et al., 2025-05-30), which is an LLM oversight/graph-anomaly paper.
  - **Not** PyPI `sentinel-agent 0.1.8`, which is an unrelated AI functional-testing agent
    (Playwright/visual regression/accessibility; repository
    `Thinknext-Software-Solutions/Sentinel`). PyPI `sentinelagent` is 404.
- **Code availability:** `UNKNOWN`. Paper claims all 516 DelegationBench v4 scenarios, DAS
  prototype, TLA+ specification, NLI fine-tuning script, manifest/output schemas and evaluation
  harness are provided as open-source Python code. However, no repository URL, package name, or
  artifact link was found in the arXiv HTML or via PyPI checks.
- **License:** `UNKNOWN` for code (no repository found). Paper is arXiv non-exclusive.
- **Install method:** `UNKNOWN` (no package/repo found).
- **Capabilities claimed (paper):**
  - Delegation Authority Service (DAS) with seven design properties P1–P7, including authority
    monotonic narrowing, policy compliance, forensic traceability, cascade-damage bounds, manifest
    checks, and output validation; properties design-guaranteed, with P1/P3–P7 checked in TLA+
    (paper claims 2,744,789 reachable states, zero invariant violations).
  - Three-point verification lifecycle: NLI intent verification plus API-call manifest enforcement
    and output validation.
  - Implementation claimed Python 3.12 with `sentence-transformers` (`all-MiniLM-L6-v2` for
    embeddings, `cross-encoder/nli-MiniLM2-L6-H768` for NLI) and a domain-fine-tuned variant.
  - Evaluation claims 516 DelegationBench v4 scenarios; fine-tuned NLI 88.3% malicious TPR and
    0% benign FPR; ~20 ms overhead dominated by NLI inference (~15 ms).
- **Strategy:** `skip` — no accessible code/artifact or license, not in adapter directories, and
  the claimed mechanism depends on external NLI model weights and probabilistic classification.
- **Risks:**
  - Claimed open-source code is not locatable; cannot reproduce or license-check.
  - Preprint (not peer-reviewed); probabilistic NLI false-positive/behavioral sensitivity.
  - Name collision with a different SentinelAgent paper and unrelated PyPI `sentinel-agent`.
- **UNKNOWNs:** code repository/availability, code license, install method, how to obtain
  artifact/dataset/models.
