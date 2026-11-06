# DECISIONS

Append-only log of architectural and build decisions made while executing `MASTER_PROMPT.md`.
Each entry records context, decision, and consequences. Orchestrator owns this file; any
agent assumption that affects interpretation goes here.

## N00 — Bootstrap

- **D0.1 Python toolchain**: `uv` with Python 3.12 (`.python-version`), src layout package
  `delegbench` under `src/`. Build backend `hatchling`. Lockfile `uv.lock` committed.
- **D0.2 Core dependencies**: `pydantic` v2, `fastapi`, `uvicorn`, `typer`, `cryptography`,
  `pyarrow`, `sse-starlette`, `httpx`, `numpy` pinned via `uv.lock`; dev group `pytest`,
  `pytest-cov`, `hypothesis`, `ruff`, `mypy`. PQC library (`liboqs-python` / noble sidecar)
  and protocol-specific libraries (`pymacaroons`, biscuit/UCAN binding) are added by N04/N08
  when their node lands, together with the lockfile update.
- **D0.3 UI workspace**: root `pnpm-workspace.yaml` with `ui/` package managed by pnpm 10.
  N00 creates only the workspace + vitest placeholder (`--passWithNoTests`); N05 owns the
  Vite/shadcn scaffold, `tsconfig`, eslint and real `lint`/`build`/`test` scripts. The
  Makefile runs `ui` lint/test only when the script exists in `ui/package.json`.
- **D0.4 Contract generation hook**: `make gen-types` invokes
  `uv run python -m contracts.export --ts ui/src/types/api.ts`. N01 owns
  `contracts/export.py` and the generated `ui/src/types/api.ts`; CI will verify a clean
  diff after regeneration (enabled in N01 when the generator lands).
- **D0.5 Results storage**: `results/*` is gitignored except `results/demo-seed/`, which may
  be committed only if produced by the real harness and badged `DEMO SEED` in the UI.
- **D0.6 Held-out attacks**: `src/delegbench/attacks/heldout/` is gitignored per section 5
  N12; generation/seed documentation is deferred to N12.
- **D0.7 CI**: GitHub Actions runs `uv sync --locked`, `pnpm install --frozen-lockfile`,
  `make lint`, `make test` on push and PR.
- **D0.8 Simulation disclaimer**: README and every UI surface state simulation-only, keys in
  memory, not production.
