SHELL := /bin/bash
.PHONY: install dev lint test gen-types bench-quick bench-full e2e clean

install:
	uv sync
	pnpm install

dev:
	@trap 'kill 0' INT TERM EXIT; \
	uv run uvicorn delegbench.api.app:app --port 8000 --reload & \
	pnpm -C ui dev & \
	wait

lint:
	uv run ruff check .
	uv run ruff format --check .
	uv run mypy src
	@if grep -q '"lint"' ui/package.json 2>/dev/null; then pnpm -C ui lint; else echo "ui lint not configured yet (N05)"; fi

test:
	uv run pytest -q
	@if grep -q '"test"' ui/package.json 2>/dev/null; then pnpm -C ui test; else echo "ui tests not configured yet (N05)"; fi

gen-types:
	uv run python -m contracts.export --ts ui/src/types/api.ts

bench-quick:
	uv run delegbench run --preset quick

bench-full:
	uv run delegbench run --preset full

e2e:
	pnpm -C ui exec playwright test

clean:
	rm -rf .pytest_cache .mypy_cache .ruff_cache htmlcov ui/.artifacts
