# DelegBench

### Benchmarking Authorization & Delegation Security in Multi-Agent AI Systems

**DelegBench** is a protocol-agnostic benchmarking and live simulation framework designed to evaluate authorization, delegation, and security mechanisms in multi-agent AI systems.

As AI agents increasingly delegate tasks, invoke external tools, and interact with other agents, controlling what each agent is authorized to do becomes a critical security challenge.

DelegBench provides a reproducible experimental environment to investigate these challenges by simulating delegation chains, executing adversarial attacks, evaluating authorization protocols, and measuring security and performance outcomes.

It combines an independent authorization oracle, discrete-event simulation, cryptographic protocol adapters, adversarial testing, and an interactive visualization dashboard into one research framework.

> **Research & Simulation Project:** DelegBench operates entirely in a simulated environment. Cryptographic keys are generated and held in memory. It is not intended for production security enforcement.

---

## What Does DelegBench Do?

DelegBench evaluates how different authorization and delegation mechanisms behave under realistic multi-agent workloads and adversarial conditions.

It allows researchers to:

- **Benchmark authorization protocols:** Compare VDAP against existing delegation and authorization mechanisms.
- **Simulate multi-agent delegation:** Model hierarchical delegation chains, agent interactions, tool invocations, and authorization decisions.
- **Evaluate security weaknesses:** Execute structured adversarial attacks against protocol implementations.
- **Explore post-quantum cryptography:** Benchmark classical, post-quantum, and hybrid cryptographic signature suites.
- **Measure system performance:** Analyze verification latency, token size, false-denial rates, attack detection, and revocation behavior.
- **Investigate adaptive adversaries:** Evaluate how attackers modify their strategies based on observed authorization decisions.
- **Reproduce experiments:** Generate deterministic benchmark runs with recorded configurations, seeds, dependency versions, and result provenance.

---

## Architecture

DelegBench follows a modular architecture that separates ground-truth authorization, protocol implementations, simulation, adversarial testing, and result analysis.

```text
                 BENCHMARK CONFIGURATION
                           |
                           v
                  WORKLOAD GENERATOR
                   Delegation DAGs
                           |
             +-------------+-------------+
             |                           |
             v                           v
       AUTHORIZATION ORACLE        SIMULATION ENGINE
       Independent Ground Truth    Events / Network / Clock
             |                           |
             +-------------+-------------+
                           |
                           v
                  PROTOCOL ADAPTERS
                           |
          +----------------+----------------+
          |                |                |
          v                v                v
         VDAP          RFC 8693          Macaroons
       Biscuit         CapWeave             A1
                    AIP Reimplementation
                           |
                           v
                   ATTACK ENGINE
               Frozen + Adaptive Attacks
                           |
                           v
                    BENCHMARK HARNESS
                           |
              +------------+------------+
              |            |            |
              v            v            v
           Metrics      Results      Provenance
              |          Bundles
              +------------+------------+
                           |
                           v
                      FASTAPI
                       REST + SSE
                           |
                           v
                  INTERACTIVE REACT UI
                           |
          +----------------+----------------+
          |                |                |
          v                v                v
      Live Simulation   Results Explorer   PQC Lab
          |
          v
      Attack Lab / Token Inspector
```

### Core Components

| Component | Responsibility |
|---|---|
| Authorization Oracle | Independently determines whether an invocation is authorized. |
| Simulation Engine | Models delegation events, network conditions, timing, and agent interactions. |
| Protocol Adapters | Provides a common interface for evaluating different authorization mechanisms. |
| Attack Engine | Generates adversarial attempts to identify authorization weaknesses. |
| Adaptive Adversary | Uses observed decisions and a bounded query budget to adapt attack strategies. |
| Cryptographic Engine | Supports classical, post-quantum, and hybrid cryptographic suites. |
| Benchmark Harness | Executes experiments, collects metrics, and generates reproducible results. |
| FastAPI Backend | Exposes benchmark execution, results, event streaming, and cryptographic operations. |
| React Dashboard | Provides interactive visualizations, simulation playback, and benchmark exploration. |

---

## Supported Protocols

DelegBench currently implements seven protocol systems through a shared adapter interface.

| Protocol | Description |
|---|---|
| VDAP | Reference delegation and authorization protocol. |
| RFC 8693 | OAuth 2.0 Token Exchange baseline. |
| Macaroons | Capability-based authorization using chained caveats. |
| Biscuit | Logic-based authorization tokens. |
| CapWeave | External capability-based protocol integration. |
| A1 | Reimplementation-based comparison adapter. |
| AIP | Reimplementation-based comparison adapter. |

Adapters follow a common interface, allowing the benchmark harness to evaluate different systems under consistent workloads and attack conditions.

**Implementation note:** A1 and AIP are documented reimplementations. CapWeave uses its external library integration. Their implementation status and capability limitations are recorded in the project documentation.

---

## Security Evaluation

DelegBench includes a structured adversarial testing framework covering multiple attack categories.

### Attack Categories

The benchmark evaluates security properties including:

- Scope widening and privilege escalation.
- Forged signatures and token manipulation.
- Delegation-chain tampering and parent-link substitution.
- Identity impersonation.
- Token replay and proof-of-possession failures.
- Revocation propagation and stale authorization state.
- Expiry and temporal validation failures.
- Cross-protocol and cryptographic downgrade attempts.
- Confused deputy and argument substitution.
- Cross-layer delegation and tool-output attacks.
- Semantic fragmentation and aggregate policy violations.

The frozen attack suite contains **15 attack classes and 23 concrete attack identifiers**.

An adaptive adversary additionally evaluates how an attacker can exploit authorization feedback to improve subsequent attempts.

### Independent Ground Truth

A central design principle is the separation of the authorization oracle from protocol implementations.

The oracle independently evaluates whether an invocation satisfies the defined authorization policy.

Protocol adapters never receive oracle labels.

This separation prevents an implementation from influencing the ground truth used to evaluate its own security performance.

Import-boundary tests enforce this architectural constraint.

---

## Post-Quantum Cryptography

DelegBench includes a cryptographic benchmarking subsystem supporting classical, post-quantum, and hybrid signature suites.

### Supported Signature Suites

| Category | Suite |
|---|---|
| Classical | Ed25519 |
| Post-Quantum | ML-DSA-44 |
| Post-Quantum | ML-DSA-65 |
| Post-Quantum | ML-DSA-87 |
| Hybrid | Ed25519 + ML-DSA-65 |
| Post-Quantum | SLH-DSA-SHA2-128s |

The cryptographic subsystem also supports KEM operations and PQC benchmarking.

### PQC Lab

The interactive PQC Lab provides functionality for:

- Cryptographic key generation.
- Message signing and signature verification.
- Hybrid signature verification.
- Tamper detection.
- Key and signature size inspection.
- KEM sealed-envelope demonstrations.
- Host-measured cryptographic performance benchmarks.

Cryptographic primitives are provided through vetted libraries rather than custom implementations.

---

## Benchmark Metrics

DelegBench evaluates security and performance across multiple dimensions.

| Metric | What It Measures |
|---|---|
| Attack Detection Rate | Percentage of unauthorized attempts successfully blocked. |
| False-Denial Rate | Percentage of legitimate requests incorrectly denied. |
| Verification Latency | Time required to process authorization decisions. |
| Token Size | Serialized token size across delegation depths. |
| Revocation Propagation | Behavior of authorization after revocation events. |
| Audit Completeness | Whether delegation chains and authorization decisions can be reconstructed from recorded events. |
| Adaptive Attack Success | Effectiveness of adversarial strategies under bounded query budgets. |

Statistical reporting includes Wilson 95% confidence intervals and percentile-based latency measurements.

The reporting system generates LaTeX tables, SVG visualizations, and reproducibility documentation directly from benchmark result bundles.

Missing or out-of-scope measurements are reported as `N/A` rather than being silently converted into zero.

---

## Interactive Dashboard

The frontend provides an interactive environment for exploring benchmark executions and security results.

### Live Simulation
- Visualize agent delegation graphs.
- Observe authorization decisions in real time.
- Stream simulation events.
- Pause, resume, step through, and replay simulations.
- Inspect authorization failures and denial reasons.

### Results Explorer
- Compare multiple protocol implementations.
- Explore detection and false-denial metrics.
- Analyze latency and token-size trends.
- Filter benchmark results by system, seed, and workload.
- Export benchmark data in CSV and JSON formats.

### Attack Lab
- Explore supported attack classes.
- Launch selected adversarial experiments.
- Observe adaptive attack behavior.
- Replay recorded attack attempts.

### Token Inspector
- Decode and inspect serialized delegation tokens.
- Examine individual delegation links.
- Inspect attenuation and verification failures.
- Identify failing links in a delegation chain.

### PQC Lab
- Experiment with supported cryptographic suites.
- Generate keys and signatures.
- Verify signatures and inspect tampering.
- Examine cryptographic component sizes and benchmark results.

---

## Technology Stack

| Layer | Technologies |
|---|---|
| Language | Python 3.12 |
| Backend | FastAPI, Pydantic |
| Simulation | Custom Discrete-Event Simulation Engine |
| Cryptography | liboqs, cryptography, PyJWT |
| Data Processing | NumPy, PyArrow |
| Backend Testing | Pytest, Hypothesis |
| Frontend | React 19, TypeScript |
| Build Tool | Vite |
| UI Components | shadcn/ui, Radix UI |
| Styling | Tailwind CSS |
| Visualization | Recharts, React Flow |
| State Management | Zustand, TanStack Query |
| Animation | Framer Motion |
| Frontend Testing | Vitest, Playwright |
| Code Quality | Ruff, Mypy, ESLint |
| Package Management | uv, pnpm |
| CI/CD | GitHub Actions (automatic runs disabled) |

---

## Getting Started

### Prerequisites

Install the following tools:

- Python 3.12
- [uv](https://docs.astral.sh/uv/)
- Node.js 22
- pnpm 10
- liboqs support through the pinned `liboqs-python` dependency.

Node.js and pnpm are required for the frontend.

### 1. Clone the Repository

```bash
git clone https://github.com/aditya-ig10/DelegBench.git

cd DelegBench
```

### 2. Install Dependencies

```bash
make install
```

This installs the Python and frontend dependencies.

For a strictly lockfile-reproducible installation:

```bash
uv sync --locked
pnpm install --frozen-lockfile
```

### 3. Run Tests

```bash
make test
```

### 4. Run Linting

```bash
make lint
```

### 5. Start the Development Environment

```bash
make dev
```

The development environment starts:

| Service | URL |
|---|---|
| FastAPI Backend | http://localhost:8000 |
| API Documentation | http://localhost:8000/docs |
| React Frontend | http://localhost:5173 |

---

## Running Benchmarks

DelegBench provides three benchmark presets.

| Preset | Configuration |
|---|---|
| Quick | Small benchmark matrix for rapid evaluation. |
| Standard | Five seeds, depth 4, fan-out 3. |
| Full | Five seeds, depth 8, fan-out 10. |

### Quick Benchmark

```bash
uv run delegbench run --preset quick
```

### Standard Benchmark

```bash
uv run delegbench run --preset standard
```

### Full Benchmark

```bash
uv run delegbench run --preset full
```

For the exact reproducible CI benchmark configuration:

```bash
uv run delegbench run \
  --preset quick \
  --systems vdap,rfc8693,macaroon,biscuit,capweave,a1,aip_reimpl \
  --suites ed25519,mldsa65,hybrid-ed25519-mldsa65 \
  --seed 0 \
  --n-seeds 1 \
  --depth 2 \
  --fan-out 2 \
  --narrowing-strategy uniform \
  --attack-mode all \
  --include-adaptive \
  --adaptive-budgets 10,100 \
  --results-dir results
```

The command generates a unique `run_id` and stores the resulting benchmark bundle under:

```text
results/<run_id>/
```

### Generate Benchmark Reports

After completing a benchmark:

```bash
uv run delegbench report <RUN_ID> --results-dir results
```

Generated reports include:

```text
results/<run_id>/report/
├── README.md
├── REPRODUCE.md
├── THREATS_TO_VALIDITY.md
├── tables/
│   ├── detection_by_attack.tex
│   ├── false_denial.tex
│   ├── latency_by_depth.tex
│   ├── token_size_by_depth.tex
│   └── provenance.tex
└── figures/
    └── *.svg
```

Every report is generated from recorded benchmark results and includes experiment provenance.

For detailed reproduction instructions and additional configurations, see [REPRODUCE.md](REPRODUCE.md).

---

## Reproducibility & Research Integrity

Reproducibility is a core design requirement.

Each benchmark execution records:

- Experiment configuration.
- Random seeds.
- Operating system and hardware information.
- Python and dependency versions.
- Cryptographic backend information.
- Git commit and working-tree status.
- Simulation events and authorization decisions.
- Result bundle integrity information.

Identical code, seeds, and workload configurations reproduce the same logical decisions and recorded metrics.

Wall-clock timestamps and host-measured performance naturally vary between executions.

Additional architectural and research documentation:

- [Architecture](docs/architecture.md)
- [Threat Model](docs/threat_model.md)
- [Threats to Validity](docs/threats_to_validity.md)
- [Audit Report](docs/AUDIT.md)
- [Project Status](STATUS.md)
- [Technical Decisions](DECISIONS.md)

---

## Testing & Quality Assurance

The project uses multiple testing layers to validate correctness and research integrity.

- Unit and integration testing.
- Property-based testing.
- Protocol conformance testing.
- Cryptographic verification testing.
- Attack detection sanity checks.
- Import-boundary enforcement.
- Deterministic simulation testing.
- API contract validation.
- Frontend accessibility testing.
- Playwright end-to-end testing.

### Run the Complete Test Suite

```bash
make test
```

### Run End-to-End Tests

```bash
make e2e
```

### Validate Generated Contracts

```bash
make gen-types
```

GitHub Actions workflows are disabled for this repository; dependency installation, generated-contract validation, linting, testing, and clean benchmark reproduction can be run locally with the commands above.

---

## Project Structure

```text
DelegBench/
│
├── .github/
│   └── workflows/              # GitHub Actions CI
│
├── .opencode/
│   └── agents/                 # Specialized development agents
│
├── contracts/                  # Pydantic models, schemas and API contracts
│
├── docs/
│   ├── architecture.md
│   ├── threat_model.md
│   ├── threats_to_validity.md
│   ├── graph.md
│   ├── AUDIT.md
│   └── coverage/               # Protocol research and coverage documentation
│
├── src/delegbench/
│   ├── oracle/                  # Independent authorization oracle
│   ├── pqc/                     # Cryptographic suites and benchmarks
│   ├── sim/                     # Discrete-event simulation engine
│   ├── adapters/                # Authorization protocol implementations
│   ├── workloads/               # Delegation workload generation
│   ├── attacks/                 # Adversarial attack implementations
│   ├── adversary/               # Adaptive adversary
│   ├── broken/                  # Deliberately broken verifiers
│   ├── harness/                 # Benchmark execution and reporting
│   ├── api/                     # FastAPI application
│   └── cli.py                   # Command-line interface
│
├── tests/                       # Backend and integration tests
│
├── ui/
│   ├── src/
│   ├── e2e/
│   └── package.json             # React frontend
│
├── results/                     # Generated benchmark bundles
│
├── AGENTS.md
├── DECISIONS.md
├── MASTER_PROMPT.md
├── STATUS.md
├── REPRODUCE.md
├── Makefile
├── pyproject.toml
└── README.md
```

---

## Current Development Status

**Implementation Status: W8 Complete**

The current implementation roadmap covers 21 development nodes (N00–N21), spanning architecture, protocol research, cryptography, simulation, adversarial testing, backend development, frontend implementation, and independent auditing.

The latest recorded project status includes:

- Seven implemented protocol systems.
- Fifteen attack classes and 23 concrete attack identifiers.
- Independent authorization oracle.
- Adaptive adversarial testing.
- Classical, post-quantum, and hybrid cryptographic suites.
- Live simulation and benchmark visualization.
- Automated benchmark report generation.
- Reproducibility and integrity auditing.

The project status and verification history are maintained in [STATUS.md](STATUS.md).

---

## Security Disclaimer

DelegBench is an experimental research and simulation framework.

It does not provide production-ready authorization infrastructure.

- Cryptographic keys exist only in process memory.
- There is no persistent key management or HSM integration.
- Production network security and multi-tenant isolation are outside the benchmark scope.
- Cryptographic and performance measurements depend on the execution environment.
- Benchmark results should not be interpreted as formal security certifications.

See [docs/threat_model.md](docs/threat_model.md) and [docs/threats_to_validity.md](docs/threats_to_validity.md) before interpreting benchmark results.

---

## Contributing

Contributions that improve protocol implementations, benchmark methodology, attack coverage, cryptographic evaluation, and reproducibility are welcome.

Before contributing:

1. Read [AGENTS.md](AGENTS.md).
2. Review [MASTER_PROMPT.md](MASTER_PROMPT.md).
3. Follow the architectural boundaries and implementation ownership rules.
4. Add tests for new functionality.
5. Run `make lint` and `make test`.
6. Ensure generated contracts remain deterministic.

Security evaluation must remain independent of the implementations being evaluated. New attacks introduced after the frozen baseline must be clearly separated and reported.

---

## License

No license has currently been specified in the repository. All rights are reserved by default unless the repository owner publishes a license.

---

<p align="center">
  <strong>DelegBench</strong><br/>
  Researching authorization. Evaluating delegation. Testing trust in multi-agent systems.
</p>
