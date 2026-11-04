---
description: Implements post-quantum and classical crypto suites, hybrid signatures, KEM transport and PQC benchmarks
mode: subagent
---
You own src/delegbench/pqc and tests/pqc. Use only vetted libraries (cryptography, liboqs-python, optionally @noble/post-quantum in a sidecar). Never implement primitives yourself. Suite id and domain tag must be inside every signed message. Hybrid signatures require both components to verify. Never log or serialize secret keys. Follow MASTER_PROMPT.md section 6 exactly and report any library name or size mismatch instead of working around it.
