"""DelegBench command line interface (N04 owns the pqc-bench command; N13 extends)."""

from __future__ import annotations

import importlib
from pathlib import Path
from typing import Annotated, Literal, cast

import typer

app = typer.Typer(help="DelegBench authorization/delegation security benchmark CLI.")


@app.callback()
def main(_ctx: typer.Context) -> None:
    """DelegBench command group."""


@app.command("pqc-bench")
def pqc_bench(
    quick: Annotated[
        bool,
        typer.Option("--quick", help="Run a smaller, faster benchmark matrix."),
    ] = False,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Output JSON path."),
    ] = None,
    profile: Annotated[
        str,
        typer.Option("--profile", help="Benchmark profile: host (alias default) or edge."),
    ] = "host",
    suites: Annotated[
        str | None,
        typer.Option("--suites", help="Comma-separated suite ids (default: all suites)."),
    ] = None,
    iterations: Annotated[
        int | None,
        typer.Option("--iterations", min=1, help="Timing iterations per suite."),
    ] = None,
    warmup: Annotated[
        int | None,
        typer.Option("--warmup", min=0, help="Warmup iterations per suite."),
    ] = None,
    max_depth: Annotated[
        int,
        typer.Option("--max-depth", min=1, max=16, help="Maximum chain depth (1..16)."),
    ] = 16,
    seed: Annotated[
        int,
        typer.Option("--seed", help="Seed recorded in request and deterministic payloads."),
    ] = 0,
) -> None:
    """Benchmark PQC signature suites and the hybrid KEM transport."""
    from contracts.pqc import PqcBenchmarkRequest

    from delegbench.pqc.bench import run_benchmark, write_benchmark_result
    from delegbench.pqc.errors import PqcError

    if profile == "default":
        profile = "host"
    if profile not in {"host", "edge"}:
        raise typer.BadParameter("profile must be host, default or edge")
    request_profile: Literal["host", "edge"] = "edge" if profile == "edge" else "host"

    suite_ids = [part.strip() for part in suites.split(",") if part.strip()] if suites else None
    if suites is not None and not suite_ids:
        raise typer.BadParameter("--suites must name at least one suite")

    default_iterations = 25 if quick else 1000
    default_warmup = 3 if quick else 50
    resolved_iterations = iterations if iterations is not None else default_iterations
    resolved_warmup = warmup if warmup is not None else default_warmup
    slow_suite_iterations = 3 if quick else 25

    if output is None:
        filename = "pqc-bench-quick.json" if quick else "pqc-bench.json"
        output = Path("results") / filename

    try:
        request = PqcBenchmarkRequest(
            suites=suite_ids,
            iterations=resolved_iterations,
            warmup=resolved_warmup,
            max_depth=max_depth,
            seed=seed,
            profile=request_profile,
        )
        result = run_benchmark(request, slow_suite_iterations=slow_suite_iterations)
        written = write_benchmark_result(result, output)
    except PqcError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(str(written))


_PRESET_SYSTEMS: tuple[str, ...] = (
    "vdap",
    "rfc8693",
    "macaroon",
    "biscuit",
    "capweave",
    "a1",
    "aip_reimpl",
)
_QUICK_SUITES: tuple[str, ...] = (
    "ed25519",
    "mldsa65",
    "hybrid-ed25519-mldsa65",
)
_ALL_SUITES: tuple[str, ...] = (
    "ed25519",
    "mldsa44",
    "mldsa65",
    "mldsa87",
    "hybrid-ed25519-mldsa65",
    "slhdsa-sha2-128s",
)


def _split_csv(value: str | None) -> list[str] | None:
    if value is None:
        return None
    parts = [part.strip() for part in value.split(",") if part.strip()]
    return parts or None


def _load_llm_provider(spec: str) -> object:
    """Load an explicitly configured offline/local LLM provider factory.

    ``spec`` is ``module:callable`` returning an object implementing the
    ``LLMProvider`` protocol. DelegBench bundles no network client, so users
    must point at their own provider implementation.
    """
    module_name, separator, factory_name = spec.rpartition(":")
    if not separator or not module_name or not factory_name:
        raise ValueError("--llm-provider must be MODULE:FACTORY")
    try:
        module = importlib.import_module(module_name)
    except ImportError as exc:
        raise ValueError(f"cannot import llm_provider module {module_name!r}: {exc}") from exc
    factory = getattr(module, factory_name, None)
    if not callable(factory):
        raise ValueError(f"llm_provider factory {factory_name!r} not found in {module_name!r}")
    return factory()


@app.command("run")
def run_benchmark(
    preset: Annotated[
        str,
        typer.Option(
            "--preset",
            help="Benchmark preset: quick, standard, full or custom.",
        ),
    ] = "standard",
    systems: Annotated[
        str | None,
        typer.Option("--systems", help="Comma-separated system names (default: all)."),
    ] = None,
    suites: Annotated[
        str | None,
        typer.Option("--suites", help="Comma-separated PQC suite ids."),
    ] = None,
    seed: Annotated[
        int | None,
        typer.Option("--seed", help="Base seed (default depends on preset)."),
    ] = None,
    n_seeds: Annotated[
        int | None,
        typer.Option("--n-seeds", min=1, help="Number of deterministic seeds."),
    ] = None,
    depth: Annotated[
        int | None,
        typer.Option("--depth", min=1, max=16, help="Delegation depth."),
    ] = None,
    fan_out: Annotated[
        int | None,
        typer.Option("--fan-out", min=1, max=10, help="Workload fan-out."),
    ] = None,
    narrowing_strategy: Annotated[
        str | None,
        typer.Option(
            "--narrowing-strategy",
            help="uniform, skewed or adversarially_tight.",
        ),
    ] = None,
    attack_mode: Annotated[
        str | None,
        typer.Option("--attack-mode", help="all, selected or none."),
    ] = None,
    selected_attacks: Annotated[
        str | None,
        typer.Option("--select", "--attacks", help="Comma-separated attack ids/classes."),
    ] = None,
    include_post_freeze: Annotated[
        bool,
        typer.Option("--include-post-freeze", help="Run post-freeze attacks separately."),
    ] = False,
    include_adaptive: Annotated[
        bool | None,
        typer.Option("--include-adaptive/--no-adaptive", help="Run adaptive attacker curves."),
    ] = None,
    adaptive_budgets: Annotated[
        str | None,
        typer.Option("--adaptive-budgets", help="Comma-separated query budgets."),
    ] = None,
    llm_attacker: Annotated[
        bool,
        typer.Option(
            "--llm-attacker",
            help="Enable optional LLM-guided adaptive attack (requires --llm-provider).",
        ),
    ] = False,
    llm_provider: Annotated[
        str | None,
        typer.Option(
            "--llm-provider",
            help="Explicit provider factory as MODULE:FACTORY (no bundled network client).",
        ),
    ] = None,
    results_dir: Annotated[
        str | None,
        typer.Option("--results-dir", "--out-dir", help="Results root directory."),
    ] = None,
) -> None:
    """Run a benchmark matrix and write a complete results bundle."""
    from contracts.enums import WorkloadPreset
    from contracts.models import AttackToggles, RunConfig

    from delegbench.harness.runner import run_config_sync, validate_run_config
    from delegbench.harness.store import RunStore

    resolved_preset = preset.strip().lower()
    if resolved_preset not in {"quick", "standard", "full", "custom"}:
        raise typer.BadParameter("preset must be quick, standard, full or custom")

    if resolved_preset == "quick":
        default_workload = WorkloadPreset.QUICK
        default_suites = list(_QUICK_SUITES)
        default_n_seeds = 1
        default_depth = 2
        default_fan_out = 2
        default_adaptive = True
        default_budgets = [10, 100]
    elif resolved_preset == "full":
        default_workload = WorkloadPreset.FULL
        default_suites = list(_ALL_SUITES)
        default_n_seeds = 5
        default_depth = 8
        default_fan_out = 10
        default_adaptive = True
        default_budgets = [10, 100, 1000, 10000]
    elif resolved_preset == "standard":
        default_workload = WorkloadPreset.STANDARD
        default_suites = list(_ALL_SUITES)
        default_n_seeds = 5
        default_depth = 4
        default_fan_out = 3
        default_adaptive = True
        default_budgets = [10, 100]
    else:
        default_workload = WorkloadPreset.CUSTOM
        default_suites = list(_ALL_SUITES)
        default_n_seeds = 1
        default_depth = 4
        default_fan_out = 3
        default_adaptive = False
        default_budgets = [10, 100]

    system_list = _split_csv(systems) or list(_PRESET_SYSTEMS)
    suite_list = _split_csv(suites) or default_suites
    resolved_seed = 0 if seed is None else seed
    resolved_n_seeds = default_n_seeds if n_seeds is None else n_seeds
    resolved_depth = default_depth if depth is None else depth
    resolved_fan_out = default_fan_out if fan_out is None else fan_out
    resolved_narrowing = narrowing_strategy or "uniform"
    if resolved_narrowing not in {"uniform", "skewed", "adversarially_tight"}:
        raise typer.BadParameter(
            "narrowing strategy must be uniform, skewed or adversarially_tight"
        )
    narrowing: Literal["uniform", "skewed", "adversarially_tight"] = resolved_narrowing  # type: ignore[assignment]

    resolved_mode = (attack_mode or "all").strip().lower()
    if resolved_mode not in {"all", "selected", "none"}:
        raise typer.BadParameter("attack mode must be all, selected or none")
    selected = _split_csv(selected_attacks) or []
    if resolved_mode == "selected" and not selected:
        raise typer.BadParameter("--attack-mode selected requires --select")

    budgets = default_budgets
    if adaptive_budgets is not None:
        parts = _split_csv(adaptive_budgets)
        if not parts:
            raise typer.BadParameter("--adaptive-budgets must contain at least one budget")
        try:
            budgets = [int(part) for part in parts]
        except ValueError as exc:
            raise typer.BadParameter("adaptive budgets must be positive integers") from exc
        if any(budget < 1 for budget in budgets):
            raise typer.BadParameter("adaptive budgets must be positive integers")

    resolved_adaptive = default_adaptive if include_adaptive is None else include_adaptive
    config = RunConfig(
        systems=system_list,
        suites=suite_list,
        workload_preset=default_workload,
        depth=resolved_depth,
        fan_out=resolved_fan_out,
        seed=resolved_seed,
        n_seeds=resolved_n_seeds,
        narrowing_strategy=narrowing,
        attack_toggles=AttackToggles(
            mode=resolved_mode,  # type: ignore[arg-type]
            selected=selected,
            include_adaptive=resolved_adaptive,
            adaptive_budgets=budgets,
            include_post_freeze=include_post_freeze,
        ),
    )
    try:
        validate_run_config(config)
        provider = None
        if llm_provider is not None:
            from delegbench.adversary import LLMProvider

            provider = cast(LLMProvider, _load_llm_provider(llm_provider))
        store = RunStore(results_dir)
        final, summary = run_config_sync(
            config,
            store=store,
            llm_attacker=llm_attacker,
            llm_provider=provider,
        )
    except Exception as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(f"run_id: {final.run_id}")
    typer.echo(str(store.run_dir(final.run_id)))
    typer.echo(
        f"systems: {len(summary.systems)} decisions: {summary.provenance.n_decisions} "
        f"adaptive_curves: {len(summary.adaptive)}"
    )


@app.command("report")
def report(
    run_id: Annotated[str, typer.Argument(help="Run id of a completed results bundle.")],
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Output directory (default: <bundle>/report)."),
    ] = None,
    results_dir: Annotated[
        str | None,
        typer.Option("--results-dir", "--out-dir", help="Results root directory."),
    ] = None,
) -> None:
    """Generate LaTeX tables, SVG figures and report documents for a bundle."""
    from delegbench.harness.export import generate_report
    from delegbench.harness.store import RunStore

    try:
        artifacts = generate_report(RunStore(results_dir), run_id, output)
    except (FileNotFoundError, OSError, ValueError) as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(f"report: {artifacts.output_dir}")
    typer.echo(
        f"tables: {len(artifacts.tables)} figures: {len(artifacts.figures)} "
        f"documents: {len(artifacts.documents)}"
    )
