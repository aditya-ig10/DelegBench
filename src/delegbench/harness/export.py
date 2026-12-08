"""Paper-oriented report exports for DelegBench results bundles (N20).

All tables and figures in a report are derived from ``summary.json`` and
``env.json`` in a real harness bundle. No metric or chart point is invented
here; missing records are rendered as N/A and never treated as zero.
"""

from __future__ import annotations

import math
import shlex
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from contracts.models import AttackInfo
from contracts.results import (
    AdaptiveCurve,
    AttackDetectionMetric,
    EnvInfo,
    LatencyByDepth,
    RateEstimate,
    ResultsSummary,
    SystemResult,
    TokenBytesByDepth,
)

from delegbench.harness.stats import wilson_interval
from delegbench.harness.store import RunStore

SIMULATION_NOTE: Final[str] = "SIMULATED — simulation only; keys live in memory, not production."
_TABLE_PACKAGES: Final[str] = "% Requires LaTeX packages: booktabs, graphicx"

_ATTACK_CLASS_ORDER: Final[tuple[str, ...]] = (
    "scope_widening",
    "caveat_stripping",
    "forged_signature",
    "replay",
    "chain_splicing",
    "link_reordering",
    "confused_deputy",
    "use_after_revoke",
    "depth_abuse",
    "stolen_token_no_key",
    "expiry_edge",
    "toctou",
    "suite_downgrade",
    "cross_layer_mcp_to_a2a",
    "semantic_fragmentation",
)

_ATTACK_CLASS_LABELS: Final[dict[str, str]] = {
    "scope_widening": "Scope widening",
    "caveat_stripping": "Caveat stripping",
    "forged_signature": "Forged signature",
    "replay": "Replay",
    "chain_splicing": "Chain splicing",
    "link_reordering": "Link reordering",
    "confused_deputy": "Confused deputy",
    "use_after_revoke": "Use after revoke",
    "depth_abuse": "Depth abuse",
    "stolen_token_no_key": "Stolen token (no key)",
    "expiry_edge": "Expiry edge",
    "toctou": "TOCTOU",
    "suite_downgrade": "Suite downgrade",
    "cross_layer_mcp_to_a2a": "Cross-layer MCP→A2A",
    "semantic_fragmentation": "Semantic fragmentation",
}

_CATEGORICAL_COLORS: Final[tuple[str, ...]] = (
    "#0072b2",
    "#e69f00",
    "#009e73",
    "#cc79a7",
    "#56b4e9",
    "#d55e00",
    "#8a7a00",
    "#4b5563",
)
_VDAP_COLOR: Final[str] = "#227b89"

_LATEX_REPLACEMENTS: Final[dict[str, str]] = {
    "\\": r"\textbackslash{}",
    "&": r"\&",
    "%": r"\%",
    "$": r"\$",
    "#": r"\#",
    "_": r"\_",
    "{": r"\{",
    "}": r"\}",
    "~": r"\textasciitilde{}",
    "^": r"\textasciicircum{}",
}


@dataclass(frozen=True)
class ReportArtifacts:
    """Paths written by :func:`generate_report`."""

    run_id: str
    output_dir: Path
    tables: tuple[Path, ...]
    figures: tuple[Path, ...]
    documents: tuple[Path, ...]
    files: tuple[Path, ...]


def _safe_id(value: str) -> str:
    cleaned = "".join(ch if (ch.isalnum() or ch in "._-") else "_" for ch in value)
    return cleaned or "run"


def _latex_escape(value: str) -> str:
    return "".join(_LATEX_REPLACEMENTS.get(ch, ch) for ch in value)


def _pct(value: float, digits: int = 1) -> str:
    return f"{value * 100:.{digits}f}"


def _latex_rate(estimate: RateEstimate | None) -> str:
    if estimate is None or estimate.trials == 0 or estimate.rate is None:
        return "N/A"
    text = f"{_pct(estimate.rate)}\\%"
    if estimate.ci_low is not None and estimate.ci_high is not None:
        text += f" [{_pct(estimate.ci_low)}, {_pct(estimate.ci_high)}]"
    return text


def _svg_pct(value: float) -> str:
    return f"{_pct(value)}%"


def _format_ns(ns: float) -> str:
    if not math.isfinite(ns):
        return "N/A"
    magnitude = abs(ns)
    if magnitude >= 1_000_000_000:
        return f"{ns / 1_000_000_000:.2f} s"
    if magnitude >= 1_000_000:
        return f"{ns / 1_000_000:.2f} ms"
    if magnitude >= 1_000:
        return f"{ns / 1_000:.2f} µs"
    return f"{round(ns)} ns"


def _format_bytes(value: float) -> str:
    if not math.isfinite(value):
        return "N/A"
    if value >= 1_048_576:
        return f"{value / 1_048_576:.2f} MiB"
    if value >= 1_024:
        return f"{value / 1_024:.2f} KiB"
    return f"{round(value)} B"


def _format_us(ns: float) -> str:
    return f"{ns / 1_000:.2f}"


def _format_ci_us(low: float | None, high: float | None) -> str:
    if low is None or high is None:
        return "N/A"
    return f"[{_format_us(low)}, {_format_us(high)}]"


def _format_bytes_number(value: float) -> str:
    if float(value).is_integer():
        return f"{int(value):,}"
    return f"{value:,.2f}"


def _format_delta(value: float | None) -> str:
    if value is None:
        return "N/A"
    sign = "+" if value > 0 else ""
    return f"{sign}{_format_bytes_number(value)}"


def _xml(value: str) -> str:
    return (
        value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
    )


def _system_header(system: SystemResult, *, latex: bool) -> str:
    name = _latex_escape(system.system) if latex else system.system
    if system.reimplementation:
        return f"{name}$^\\dagger$" if latex else f"{name}*"
    return name


def _system_colors(summary: ResultsSummary) -> dict[str, str]:
    colors: dict[str, str] = {}
    index = 0
    for system in summary.systems:
        if system.system == "vdap":
            colors[system.system] = _VDAP_COLOR
        else:
            colors[system.system] = _CATEGORICAL_COLORS[index % len(_CATEGORICAL_COLORS)]
            index += 1
    return colors


def _latex_preamble(summary: ResultsSummary, description: str) -> list[str]:
    provenance = summary.provenance
    seeds = ", ".join(str(seed) for seed in summary.seeds) or "none"
    return [
        "% DelegBench generated LaTeX — do not edit by hand.",
        f"% {description}",
        f"% run_id: {provenance.run_id}",
        f"% seeds: {seeds}",
        f"% n_decisions: {provenance.n_decisions}",
        f"% generated_at: {provenance.generated_at}",
        f"% simulated: {str(provenance.simulated).lower()}",
        f"% demo_seed: {str(provenance.demo_seed).lower()}",
        _TABLE_PACKAGES,
        "",
    ]


def _reimplementation_note(summary: ResultsSummary) -> list[str]:
    names = [system.system for system in summary.systems if system.reimplementation]
    if not names:
        return []
    escaped = ", ".join(_latex_escape(name) for name in names)
    return [
        "",
        "\\emph{Note:} $^\\dagger$ marks an adapter marked "
        f"\\texttt{{reimplementation: true}} ({escaped}); "
        "its behavior is rebuilt from papers/documentation, not the original code.",
    ]


def _attack_rows(summary: ResultsSummary) -> list[tuple[str, AttackInfo | None]]:
    infos = {info.id: info for info in summary.attacks}
    metrics: dict[str, AttackDetectionMetric] = {}
    for system in summary.systems:
        for metric in system.by_attack:
            metrics.setdefault(metric.attack_id, metric)
    ids = list(infos)
    for attack_id in metrics:
        if attack_id not in infos:
            ids.append(attack_id)

    def sort_key(attack_id: str) -> tuple[int, str]:
        info = infos.get(attack_id)
        class_id = info.class_id if info is not None else metrics[attack_id].class_id
        class_value = str(class_id)
        order = (
            _ATTACK_CLASS_ORDER.index(class_value) + 1 if class_value in _ATTACK_CLASS_ORDER else 99
        )
        number = info.class_number if info is not None else order
        return (number, attack_id)

    return [(attack_id, infos.get(attack_id)) for attack_id in sorted(ids, key=sort_key)]


def render_detection_latex(summary: ResultsSummary, *, in_scope: bool = False) -> str:
    """Detection by attack id x system table (all-attacks or in-scope view)."""

    systems = summary.systems
    rows = _attack_rows(summary)
    view = "in-scope attacks" if in_scope else "all attacks"
    label = "tab:delegbench-detection-in-scope" if in_scope else "tab:delegbench-detection-all"
    lines = _latex_preamble(summary, f"Detection by attack x system ({view})")
    lines.extend(
        [
            "\\begin{table}[htbp]",
            "\\centering",
            "\\scriptsize",
            f"\\caption{{Detection by attack and system ({view}); values are "
            "TP/trials percentage with Wilson 95\\% CI in brackets.}"
            f"\\label{{{label}}}",
            "\\resizebox{\\textwidth}{!}{%",
            f"\\begin{{tabular}}{{ll{'c' * len(systems)}}}",
            "\\toprule",
            "Attack & Class & "
            + " & ".join(_system_header(system, latex=True) for system in systems)
            + " \\\\",
            "\\midrule",
        ]
    )
    for attack_id, info in rows:
        if info is not None:
            class_value = str(info.class_id)
        else:
            class_value = _attack_rows_class(summary, attack_id)
        cell_values: list[str] = []
        for system in systems:
            metric = next(
                (entry for entry in system.by_attack if entry.attack_id == attack_id),
                None,
            )
            if metric is None:
                cell_values.append("N/A")
            elif in_scope:
                if not metric.cap_claimed or metric.in_scope is None:
                    cell_values.append("N/A")
                else:
                    cell_values.append(_latex_rate(metric.in_scope))
            else:
                cell_values.append(_latex_rate(metric.all_attacks))
        attack_label = _latex_escape(attack_id)
        if info is not None and info.post_freeze:
            attack_label += "$^\\ddagger$"
        lines.append(
            f"{attack_label} & {_latex_escape(class_value)} & " + " & ".join(cell_values) + " \\\\"
        )
    lines.extend(
        [
            "\\bottomrule",
            "\\end{tabular}%",
            "}",
            "\\par\\smallskip",
            "\\parbox{\\linewidth}{\\footnotesize Detection = blocked unauthorized requests / "
            "evaluated attack trials. N/A means no applicable or claimed-capability trial "
            "records; it is never treated as a pass or as 0\\%. "
            + (
                "In-scope rates exclude attack classes whose required defense capability the "
                "system does not claim. "
                if in_scope
                else "All-attacks rates include every attack class recorded for that system. "
            )
            + "Confidence intervals are Wilson 95\\% intervals from the recorded counts."
            + (
                " $^\\ddagger$ marks post-freeze attacks, reported separately."
                if any(info is not None and info.post_freeze for _, info in rows)
                else ""
            )
            + "}",
            *_reimplementation_note(summary),
            "\\end{table}",
            "",
        ]
    )
    return "\n".join(lines)


def _attack_rows_class(summary: ResultsSummary, attack_id: str) -> str:
    for system in summary.systems:
        for metric in system.by_attack:
            if metric.attack_id == attack_id:
                return str(metric.class_id)
    return "unknown"


def render_false_denial_latex(summary: ResultsSummary) -> str:
    """False-denial rate with Wilson CIs by system and by workload case."""

    lines = _latex_preamble(summary, "False denial with Wilson 95% confidence intervals")
    lines.extend(
        [
            "\\begin{table}[htbp]",
            "\\centering",
            "\\small",
            "\\caption{False denial by system: denied authorized benign requests / "
            "benign requests. N/A means no benign trials recorded and is never zero.}"
            "\\label{tab:delegbench-false-denial}",
            "\\begin{tabular}{llrc}",
            "\\toprule",
            "System & Reimplementation & FP/benign & False denial [95\\% CI] \\\\",
            "\\midrule",
        ]
    )
    for system in summary.systems:
        reimpl = "yes" if system.reimplementation else "no"
        estimate = system.false_denial
        counts = f"{estimate.successes}/{estimate.trials}" if estimate.trials > 0 else "N/A"
        lines.append(
            f"{_system_header(system, latex=True)} & {reimpl} & {counts} & "
            f"{_latex_rate(estimate)} \\\\"
        )
    lines.extend(
        [
            "\\bottomrule",
            "\\end{tabular}",
            *_reimplementation_note(summary),
            "\\end{table}",
            "",
        ]
    )

    cases: list[str] = []
    seen: set[str] = set()
    for system in summary.systems:
        for item in system.false_denial_by_case:
            if item.workload_case not in seen:
                seen.add(item.workload_case)
                cases.append(item.workload_case)
    if cases:
        lines.extend(
            [
                "\\begin{table}[htbp]",
                "\\centering",
                "\\scriptsize",
                "\\caption{False denial by workload case and system (percentage with "
                "Wilson 95\\% CI). N/A means no benign trials for that case.}"
                "\\label{tab:delegbench-false-denial-cases}",
                "\\resizebox{\\textwidth}{!}{%",
                f"\\begin{{tabular}}{{l{'c' * len(summary.systems)}}}",
                "\\toprule",
                "Workload case & "
                + " & ".join(_system_header(system, latex=True) for system in summary.systems)
                + " \\\\",
                "\\midrule",
            ]
        )
        for case in cases:
            cells: list[str] = []
            for system in summary.systems:
                case_metric = next(
                    (entry for entry in system.false_denial_by_case if entry.workload_case == case),
                    None,
                )
                cells.append(
                    _latex_rate(case_metric.false_denial if case_metric is not None else None)
                )
            lines.append(f"{_latex_escape(case)} & " + " & ".join(cells) + " \\\\")
        lines.extend(
            [
                "\\bottomrule",
                "\\end{tabular}%",
                "}",
                "\\end{table}",
                "",
            ]
        )
    return "\n".join(lines)


def _ordered_suites(preferred: list[str], observed: list[str]) -> list[str]:
    ordered: list[str] = []
    seen: set[str] = set()
    for suite in [*preferred, *observed]:
        if suite not in seen:
            seen.add(suite)
            ordered.append(suite)
    return ordered


def _observed_latency_suites(summary: ResultsSummary) -> list[str]:
    return _ordered_suites(
        list(summary.config.suites),
        [entry.suite for system in summary.systems for entry in system.latency_by_depth],
    )


def _observed_token_suites(summary: ResultsSummary) -> list[str]:
    return _ordered_suites(
        list(summary.config.suites),
        [entry.suite for system in summary.systems for entry in system.token_bytes_by_depth],
    )


def render_latency_latex(summary: ResultsSummary) -> str:
    """Latency by chain depth, suite and system (p50/p95/p99 with p99 CI)."""

    suite_order = _observed_latency_suites(summary)
    lines = _latex_preamble(summary, "Latency by chain depth (host+s imulated timing)")
    lines.extend(
        [
            "\\begin{table}[htbp]",
            "\\centering",
            "\\scriptsize",
            "\\caption{Latency by chain depth and system. Values are microseconds; "
            "p99 includes the recorded bootstrap 95\\% CI in brackets.}"
            "\\label{tab:delegbench-latency}",
            "\\resizebox{\\textwidth}{!}{%",
            "\\begin{tabular}{llrcrrrrr}",
            "\\toprule",
            "Suite & System & Depth & n & p50 ($\\mu$s) & p95 ($\\mu$s) & "
            "p99 ($\\mu$s) & p99 95\\% CI ($\\mu$s) \\\\",
            "\\midrule",
        ]
    )
    system_order = {system.system: index for index, system in enumerate(summary.systems)}
    rows: list[
        tuple[
            int,
            int,
            int,
            str,
            SystemResult,
            int,
            float,
            float,
            float,
            float | None,
            float | None,
        ]
    ] = []
    for system in summary.systems:
        for entry in system.latency_by_depth:
            suite_index = suite_order.index(entry.suite) if entry.suite in suite_order else 99
            rows.append(
                (
                    suite_index,
                    entry.depth,
                    system_order[system.system],
                    entry.suite,
                    system,
                    entry.n,
                    entry.p50_ns,
                    entry.p95_ns,
                    entry.p99_ns,
                    entry.p99_ci_low_ns,
                    entry.p99_ci_high_ns,
                )
            )
    rows.sort(key=lambda row: (row[0], row[1], row[2]))
    previous_suite: str | None = None
    for (
        _suite_index,
        depth,
        _system_index,
        suite,
        system,
        n,
        p50,
        p95,
        p99,
        ci_low,
        ci_high,
    ) in rows:
        if previous_suite is not None and suite != previous_suite:
            lines.append("\\midrule")
        previous_suite = suite
        lines.append(
            f"{_latex_escape(suite)} & {_system_header(system, latex=True)} & {depth} & "
            f"{n:,} & {_format_us(p50)} & {_format_us(p95)} & {_format_us(p99)} & "
            f"{_format_ci_us(ci_low, ci_high)} \\\\"
        )
    if not rows:
        lines.append("No recorded latency-by-depth entries & & & & & & & \\\\")
    lines.extend(
        [
            "\\bottomrule",
            "\\end{tabular}%",
            "}",
            "\\par\\smallskip",
            "\\parbox{\\linewidth}{\\footnotesize Latency is end-to-end simulated/measured "
            "gateway latency recorded in the bundle at the given chain depth and suite; it "
            "includes the simulated network model plus measured host verification time. "
            "Host-only measurements must not be extrapolated to edge hardware.}",
            *_reimplementation_note(summary),
            "\\end{table}",
            "",
        ]
    )
    return "\n".join(lines)


def render_token_size_latex(summary: ResultsSummary) -> str:
    """Token size by chain depth per PQC suite and system."""

    suite_order = _observed_token_suites(summary)
    lines = _latex_preamble(summary, "Token size by chain depth per PQC suite")
    lines.extend(
        [
            "\\begin{table}[htbp]",
            "\\centering",
            "\\scriptsize",
            "\\caption{Serialized token size by chain depth, suite and system. Bytes; "
            "per-hop delta is recorded by the harness (N/A if unavailable).}"
            "\\label{tab:delegbench-token-bytes}",
            "\\resizebox{\\textwidth}{!}{%",
            "\\begin{tabular}{llrlrrrrr}",
            "\\toprule",
            "Suite & System & Depth & n & Mean (B) & p50 (B) & p99 (B) & Per-hop delta (B) \\\\",
            "\\midrule",
        ]
    )
    system_order = {system.system: index for index, system in enumerate(summary.systems)}
    rows: list[tuple[int, int, int, str, SystemResult, int, float, float, float, float | None]] = []
    for system in summary.systems:
        for entry in system.token_bytes_by_depth:
            suite_index = suite_order.index(entry.suite) if entry.suite in suite_order else 99
            rows.append(
                (
                    suite_index,
                    entry.depth,
                    system_order[system.system],
                    entry.suite,
                    system,
                    entry.n,
                    entry.mean_bytes,
                    entry.p50_bytes,
                    entry.p99_bytes,
                    entry.per_hop_delta_bytes,
                )
            )
    rows.sort(key=lambda row: (row[0], row[1], row[2]))
    previous_suite: str | None = None
    for _suite_index, depth, _system_index, suite, system, n, mean_b, p50_b, p99_b, delta in rows:
        if previous_suite is not None and suite != previous_suite:
            lines.append("\\midrule")
        previous_suite = suite
        lines.append(
            f"{_latex_escape(suite)} & {_system_header(system, latex=True)} & {depth} & "
            f"{n:,} & {_format_bytes_number(mean_b)} & {_format_bytes_number(p50_b)} & "
            f"{_format_bytes_number(p99_b)} & {_format_delta(delta)} \\\\"
        )
    if not rows:
        lines.append("No recorded token-size entries & & & & & & & \\\\")
    lines.extend(
        [
            "\\bottomrule",
            "\\end{tabular}%",
            "}",
            "\\par\\smallskip",
            "\\parbox{\\linewidth}{\\footnotesize Mean, p50 and p99 are recorded token byte "
            "statistics at each depth and suite; p50/p99 are nearest-rank percentiles matching "
            "the harness/UI. Per-hop delta is the recorded mean difference from the previous "
            "depth (not recomputed here).}",
            *_reimplementation_note(summary),
            "\\end{table}",
            "",
        ]
    )
    return "\n".join(lines)


def render_provenance_latex(summary: ResultsSummary) -> str:
    """LaTeX macros carrying bundle provenance for paper captions/footers."""

    provenance = summary.provenance
    seeds = ", ".join(str(seed) for seed in summary.seeds) or "none"
    lines = _latex_preamble(summary, "Provenance macros")
    lines.extend(
        [
            f"\\newcommand{{\\DelegBenchRunId}}{{{_latex_escape(provenance.run_id)}}}",
            f"\\newcommand{{\\DelegBenchSeeds}}{{{_latex_escape(seeds)}}}",
            f"\\newcommand{{\\DelegBenchNDecisions}}{{{provenance.n_decisions}}}",
            f"\\newcommand{{\\DelegBenchGeneratedAt}}{{{_latex_escape(provenance.generated_at)}}}",
            "\\newcommand{\\DelegBenchSimulated}{true}",
            f"\\newcommand{{\\DelegBenchSimulationNote}}{{{_latex_escape(SIMULATION_NOTE)}}}",
            "",
        ]
    )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# SVG figures
# ---------------------------------------------------------------------------


def _svg_document(
    summary: ResultsSummary,
    *,
    title: str,
    description: str,
    width: int,
    height: int,
    body: list[str],
) -> str:
    provenance = summary.provenance
    seeds = ", ".join(str(seed) for seed in summary.seeds) or "none"
    footer = (
        f"SIMULATED · run {provenance.run_id} · seeds {seeds} · "
        f"n_decisions {provenance.n_decisions} · {provenance.generated_at}"
    )
    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img" aria-labelledby="chart-title chart-desc">',
        f'<title id="chart-title">{_xml(title)}</title>',
        f'<desc id="chart-desc">{_xml(description)} {_xml(footer)}</desc>',
        f'<rect width="{width}" height="{height}" fill="#ffffff"/>',
        f'<text x="{width / 2:.1f}" y="24" text-anchor="middle" '
        'font-family="Inter, Arial, sans-serif" font-size="15" font-weight="600" '
        f'fill="#1f2933">{_xml(title)}</text>',
        *body,
        f'<text x="16" y="{height - 10}" font-family="Inter, Arial, sans-serif" '
        f'font-size="9" fill="#5b6470">{_xml(footer)}</text>',
        "</svg>",
        "",
    ]
    return "\n".join(lines)


def _legend(
    items: list[tuple[str, str]],
    *,
    x: float,
    y: float,
    max_width: float,
    item_width: float = 112.0,
) -> tuple[list[str], float]:
    elements: list[str] = []
    cursor = x
    row_y = y
    rows = 1
    for label, color in items:
        if cursor + item_width > x + max_width and cursor > x:
            cursor = x
            row_y += 17
            rows += 1
        elements.extend(
            [
                f'<rect x="{cursor:.1f}" y="{row_y - 9:.1f}" width="9" height="9" rx="2" '
                f'fill="{_xml(color)}"/>',
                f'<text x="{cursor + 13:.1f}" y="{row_y:.1f}" '
                'font-family="Inter, Arial, sans-serif" font-size="10" '
                f'fill="#4b5563">{_xml(label)}</text>',
            ]
        )
        cursor += item_width
    return elements, y + (rows - 1) * 17 + 18


def _axis_y(
    *,
    x0: float,
    y0: float,
    plot_w: float,
    plot_h: float,
    max_value: float,
    label: str,
    formatter: object,
) -> tuple[list[str], object]:
    elements: list[str] = []
    if not callable(formatter):
        raise TypeError("formatter must be callable")
    for index in range(5):
        value = max_value * index / 4
        y = y0 + plot_h - (value / max_value) * plot_h if max_value > 0 else y0 + plot_h
        elements.extend(
            [
                f'<line x1="{x0:.1f}" y1="{y:.1f}" x2="{x0 + plot_w:.1f}" y2="{y:.1f}" '
                'stroke="#e5e7eb" stroke-width="1"/>',
                f'<text x="{x0 - 8:.1f}" y="{y + 3:.1f}" text-anchor="end" '
                'font-family="Inter, Arial, sans-serif" font-size="10" '
                f'fill="#4b5563">{_xml(formatter(value))}</text>',
            ]
        )
    elements.extend(
        [
            f'<line x1="{x0:.1f}" y1="{y0:.1f}" x2="{x0:.1f}" y2="{y0 + plot_h:.1f}" '
            'stroke="#9ca3af" stroke-width="1"/>',
            f'<line x1="{x0:.1f}" y1="{y0 + plot_h:.1f}" x2="{x0 + plot_w:.1f}" '
            f'y2="{y0 + plot_h:.1f}" stroke="#9ca3af" stroke-width="1"/>',
            f'<text x="{x0 - 48:.1f}" y="{y0 + plot_h / 2:.1f}" text-anchor="middle" '
            'font-family="Inter, Arial, sans-serif" font-size="10" fill="#4b5563" '
            f'transform="rotate(-90 {x0 - 48:.1f} {y0 + plot_h / 2:.1f})">{_xml(label)}</text>',
        ]
    )
    return elements, formatter


def _rate_formatter(value: float) -> str:
    return _svg_pct(value)


def _nice_max(values: list[float], *, ratio: bool = False) -> float:
    if ratio:
        return 1.0
    finite = [value for value in values if math.isfinite(value) and value > 0]
    if not finite:
        return 1.0
    return max(finite) * 1.08


def _bar_chart_svg(
    summary: ResultsSummary,
    *,
    title: str,
    description: str,
    categories: list[str],
    series: list[tuple[str, str, list[float | None], list[tuple[float, float] | None]]],
    y_label: str,
    y_formatter: object,
    max_value: float = 1.0,
    width: int = 1040,
    height: int = 560,
    hatch_na: bool = False,
) -> str:
    if not callable(y_formatter):
        raise TypeError("y_formatter must be callable")
    colors = _system_colors(summary)
    legend_items = [(name, colors.get(name, color)) for name, color, _, _ in series]
    legend_lines, legend_end = _legend(
        legend_items,
        x=76,
        y=52,
        max_width=width - 128,
        item_width=max(82.0, min(130.0, (width - 150) / max(1, len(series)))),
    )
    top = max(78.0, legend_end + 8)
    left = 78.0
    right = 28.0
    bottom = 94.0
    plot_w = width - left - right
    plot_h = height - top - bottom
    y0 = top
    x0 = left
    elements: list[str] = [
        '<defs><pattern id="na-hatch" width="6" height="6" '
        'patternUnits="userSpaceOnUse" patternTransform="rotate(45)">'
        '<line x1="0" y1="0" x2="0" y2="6" stroke="#9aa3ad" '
        'stroke-width="1.5"/></pattern></defs>'
    ]
    elements.extend(legend_lines)
    y_elements, _ = _axis_y(
        x0=x0,
        y0=y0,
        plot_w=plot_w,
        plot_h=plot_h,
        max_value=max_value,
        label=y_label,
        formatter=y_formatter,
    )
    elements.extend(y_elements)
    if not categories:
        elements.append(
            f'<text x="{width / 2:.1f}" y="{height / 2:.1f}" text-anchor="middle" '
            'font-family="Inter, Arial, sans-serif" font-size="12" fill="#6b7280">'
            "No recorded data</text>"
        )
        return _svg_document(
            summary,
            title=title,
            description=description,
            width=width,
            height=height,
            body=elements,
        )
    slot = plot_w / len(categories)
    group_width = slot * 0.78
    bar_width = max(2.0, min(18.0, group_width / max(1, len(series))))
    for category_index, category in enumerate(categories):
        category_x = x0 + slot * category_index
        group_x = category_x + (slot - group_width) / 2
        for series_index, (_name, color, values, errors) in enumerate(series):
            value = values[category_index]
            if value is None:
                if hatch_na:
                    bar_x = group_x + series_index * bar_width
                    elements.append(
                        f'<rect x="{bar_x:.1f}" y="{y0:.1f}" width="{bar_width:.1f}" '
                        f'height="{plot_h:.1f}" fill="url(#na-hatch)" stroke="#cbd5e1" '
                        'stroke-dasharray="3 2" stroke-width="0.7"/>'
                    )
                continue
            bar_x = group_x + series_index * bar_width
            bar_h = plot_h * max(0.0, min(1.0, value / max_value)) if max_value > 0 else 0.0
            bar_y = y0 + plot_h - bar_h
            elements.append(
                f'<rect x="{bar_x:.1f}" y="{bar_y:.1f}" width="{bar_width:.1f}" '
                f'height="{bar_h:.1f}" rx="1.5" fill="{_xml(color)}"/>'
            )
            error = errors[category_index]
            if error is not None:
                low, high = error
                low_y = y0 + plot_h - plot_h * max(0.0, min(1.0, low / max_value))
                high_y = y0 + plot_h - plot_h * max(0.0, min(1.0, high / max_value))
                center_x = bar_x + bar_width / 2
                elements.append(
                    f'<line x1="{center_x:.1f}" y1="{low_y:.1f}" x2="{center_x:.1f}" '
                    f'y2="{high_y:.1f}" stroke="#111827" stroke-width="1"/>'
                    f'<line x1="{center_x - 3:.1f}" y1="{low_y:.1f}" '
                    f'x2="{center_x + 3:.1f}" y2="{low_y:.1f}" stroke="#111827" '
                    'stroke-width="1"/>'
                    f'<line x1="{center_x - 3:.1f}" y1="{high_y:.1f}" '
                    f'x2="{center_x + 3:.1f}" y2="{high_y:.1f}" stroke="#111827" '
                    'stroke-width="1"/>'
                )
        label_x = category_x + slot / 2
        label_y = y0 + plot_h + 16
        elements.append(
            f'<text x="{label_x:.1f}" y="{label_y:.1f}" text-anchor="end" '
            'font-family="Inter, Arial, sans-serif" font-size="10" fill="#4b5563" '
            f'transform="rotate(-28 {label_x:.1f} {label_y:.1f})">{_xml(category)}</text>'
        )
    return _svg_document(
        summary,
        title=title,
        description=description,
        width=width,
        height=height,
        body=elements,
    )


def _detection_model(summary: ResultsSummary) -> tuple[list[str], list[dict[str, object]]]:
    """Mirror the UI's detection-by-class aggregation without importing the UI."""

    present: set[str] = set()
    metadata_caps: dict[str, str] = {}
    for info in summary.attacks:
        metadata_caps[str(info.class_id)] = str(info.required_defense_cap)
    for system in summary.systems:
        for metric in system.by_attack:
            present.add(str(metric.class_id))
            metadata_caps.setdefault(str(metric.class_id), str(metric.required_defense_cap))
    classes = [class_id for class_id in _ATTACK_CLASS_ORDER if class_id in present]
    rows: list[dict[str, object]] = []
    for system in summary.systems:
        cells: list[dict[str, object]] = []
        for class_id in classes:
            metrics = [metric for metric in system.by_attack if str(metric.class_id) == class_id]
            required_cap = (
                str(metrics[0].required_defense_cap) if metrics else metadata_caps.get(class_id)
            )
            cap_claimed = (
                all(metric.cap_claimed for metric in metrics)
                if metrics
                else required_cap is not None
                and required_cap in {str(cap) for cap in system.capabilities}
            )
            successes = sum(metric.all_attacks.successes for metric in metrics)
            trials = sum(metric.all_attacks.trials for metric in metrics)
            status = "na"
            rate: float | None = None
            ci_low: float | None = None
            ci_high: float | None = None
            if metrics and not cap_claimed:
                status = "unclaimed"
                if trials > 0:
                    rate = successes / trials
            elif metrics and trials > 0:
                status = "measured"
                rate = successes / trials
                ci_low, ci_high = wilson_interval(successes, trials)
            elif metrics:
                status = "na"
            cells.append(
                {
                    "class_id": class_id,
                    "status": status,
                    "cap_claimed": cap_claimed,
                    "successes": successes,
                    "trials": trials,
                    "rate": rate,
                    "ci_low": ci_low,
                    "ci_high": ci_high,
                }
            )
        rows.append({"system": system, "cells": cells})
    return classes, rows


def render_detection_heatmap_svg(summary: ResultsSummary) -> str:
    classes, rows = _detection_model(summary)
    left = 160.0
    top = 84.0
    cell_w = 56.0
    cell_h = 42.0
    width = max(1040, int(left + max(1, len(classes)) * cell_w + 36))
    height = int(top + max(1, len(rows)) * cell_h + 110)
    elements: list[str] = [
        '<defs><pattern id="unclaimed-hatch" width="6" height="6" '
        'patternUnits="userSpaceOnUse" patternTransform="rotate(45)">'
        '<line x1="0" y1="0" x2="0" y2="6" stroke="#c98a00" stroke-opacity="0.55" '
        'stroke-width="1.5"/></pattern></defs>'
    ]
    for class_index, class_id in enumerate(classes):
        x = left + class_index * cell_w + cell_w / 2
        y = top - 12
        label = _ATTACK_CLASS_LABELS.get(class_id, class_id)
        elements.append(
            f'<text x="{x:.1f}" y="{y:.1f}" text-anchor="end" '
            'font-family="Inter, Arial, sans-serif" font-size="9" fill="#4b5563" '
            f'transform="rotate(-35 {x:.1f} {y:.1f})">{_xml(label)}</text>'
        )
    for row_index, row in enumerate(rows):
        system = row["system"]
        if not isinstance(system, SystemResult):
            continue
        y = top + row_index * cell_h
        label = system.system + ("*" if system.reimplementation else "")
        elements.append(
            f'<text x="{left - 10:.1f}" y="{y + cell_h / 2 + 4:.1f}" text-anchor="end" '
            'font-family="Inter, Arial, sans-serif" font-size="10" '
            f'fill="#1f2933">{_xml(label)}</text>'
        )
        cells = row["cells"]
        if not isinstance(cells, list):
            continue
        for class_index, raw_cell in enumerate(cells):
            if not isinstance(raw_cell, dict):
                continue
            x = left + class_index * cell_w
            status = str(raw_cell.get("status"))
            rate = raw_cell.get("rate")
            if status == "measured" and isinstance(rate, (int, float)):
                opacity = 0.1 + 0.52 * float(rate)
                fill = _VDAP_COLOR
                cell_label = _svg_pct(float(rate))
                elements.extend(
                    [
                        f'<rect x="{x:.1f}" y="{y:.1f}" width="{cell_w:.1f}" '
                        f'height="{cell_h:.1f}" fill="{fill}" fill-opacity="{opacity:.2f}" '
                        'stroke="#ffffff" stroke-width="1"/>',
                        f'<text x="{x + cell_w / 2:.1f}" y="{y + cell_h / 2 + 3:.1f}" '
                        'text-anchor="middle" font-family="Inter, Arial, sans-serif" '
                        f'font-size="10" fill="#0f172a">{_xml(cell_label)}</text>',
                    ]
                )
            elif status == "unclaimed":
                elements.extend(
                    [
                        f'<rect x="{x:.1f}" y="{y:.1f}" width="{cell_w:.1f}" '
                        f'height="{cell_h:.1f}" fill="url(#unclaimed-hatch)" '
                        'stroke="#d8b15a" stroke-dasharray="3 2" stroke-width="1"/>',
                        f'<text x="{x + cell_w / 2:.1f}" y="{y + cell_h / 2 + 3:.1f}" '
                        'text-anchor="middle" font-family="Inter, Arial, sans-serif" '
                        'font-size="8" fill="#6b4b00">unclaimed</text>',
                    ]
                )
            else:
                elements.extend(
                    [
                        f'<rect x="{x:.1f}" y="{y:.1f}" width="{cell_w:.1f}" '
                        f'height="{cell_h:.1f}" fill="#f3f4f6" stroke="#ffffff" '
                        'stroke-width="1"/>',
                        f'<text x="{x + cell_w / 2:.1f}" y="{y + cell_h / 2 + 3:.1f}" '
                        'text-anchor="middle" font-family="Inter, Arial, sans-serif" '
                        f'font-size="9" fill="#6b7280">N/A</text>',
                    ]
                )
    elements.append(
        f'<text x="{left:.1f}" y="{height - 38:.1f}" font-family="Inter, Arial, sans-serif" '
        'font-size="10" fill="#4b5563">Measured cells show pooled detection rate with '
        "shading; N/A and unclaimed are never passes. * reimplementation. "
        "Exact counts/CIs are in the LaTeX tables.</text>"
    )
    return _svg_document(
        summary,
        title="Detection by attack class and system",
        description="Heatmap of pooled detection rates per attack class for each system; "
        "unclaimed classes are hatched and N/A cells are not passes.",
        width=width,
        height=height,
        body=elements,
    )


def render_detection_bars_svg(summary: ResultsSummary) -> str:
    classes, rows = _detection_model(summary)
    systems = [row["system"] for row in rows if isinstance(row["system"], SystemResult)]
    assert all(isinstance(item, SystemResult) for item in systems)
    typed_systems: list[SystemResult] = [item for item in systems if isinstance(item, SystemResult)]
    colors = _system_colors(summary)
    series: list[tuple[str, str, list[float | None], list[tuple[float, float] | None]]] = []
    for system in typed_systems:
        values: list[float | None] = []
        errors: list[tuple[float, float] | None] = []
        for class_id in classes:
            cell: dict[str, object] | None = None
            for row in rows:
                row_system = row["system"]
                if isinstance(row_system, SystemResult) and row_system.system == system.system:
                    cells = row["cells"]
                    if isinstance(cells, list):
                        for raw in cells:
                            if isinstance(raw, dict) and raw.get("class_id") == class_id:
                                cell = raw
                                break
                    break
            rate_value = cell.get("rate") if cell is not None else None
            if (
                cell is not None
                and cell.get("status") == "measured"
                and isinstance(rate_value, (int, float))
            ):
                value = float(rate_value)
                values.append(value)
                low = cell.get("ci_low")
                high = cell.get("ci_high")
                errors.append(
                    (float(low), float(high))
                    if isinstance(low, (int, float)) and isinstance(high, (int, float))
                    else None
                )
            else:
                values.append(None)
                errors.append(None)
        series.append(
            (
                system.system,
                colors.get(system.system, _CATEGORICAL_COLORS[-1]),
                values,
                errors,
            )
        )
    return _bar_chart_svg(
        summary,
        title="Per-class detection by system",
        description="Grouped bars of measured detection rates by attack class for each "
        "system; unclaimed and N/A classes are omitted and never drawn as zero.",
        categories=[_ATTACK_CLASS_LABELS.get(class_id, class_id) for class_id in classes],
        series=series,
        y_label="detection rate",
        y_formatter=_rate_formatter,
        max_value=1.0,
    )


def render_false_denial_systems_svg(summary: ResultsSummary) -> str:
    categories: list[str] = []
    values: list[float | None] = []
    errors: list[tuple[float, float] | None] = []
    for system in summary.systems:
        categories.append(system.system)
        estimate = system.false_denial
        if estimate.trials == 0 or estimate.rate is None:
            values.append(None)
            errors.append(None)
        else:
            values.append(estimate.rate)
            low = estimate.ci_low
            high = estimate.ci_high
            errors.append((low, high) if low is not None and high is not None else None)
    return _bar_chart_svg(
        summary,
        title="False denial by system",
        description="Bars of false-denial rate (denied authorized requests / benign "
        "requests) with 95% confidence interval whiskers; hatched bars are N/A, not zero.",
        categories=categories,
        series=[
            (
                "False denial",
                "#c98a00",
                values,
                errors,
            )
        ],
        y_label="false denial rate",
        y_formatter=_rate_formatter,
        max_value=1.0,
        hatch_na=True,
    )


def render_false_denial_cases_svg(summary: ResultsSummary) -> str:
    systems = summary.systems
    colors = _system_colors(summary)
    cases: list[str] = []
    seen: set[str] = set()
    for system in systems:
        for item in system.false_denial_by_case:
            if item.workload_case not in seen:
                seen.add(item.workload_case)
                cases.append(item.workload_case)
    if not cases:
        return _svg_document(
            summary,
            title="False denial by workload case",
            description="No per-case false-denial records are present in this bundle.",
            width=1040,
            height=300,
            body=[
                '<text x="520" y="160" text-anchor="middle" '
                'font-family="Inter, Arial, sans-serif" font-size="12" fill="#6b7280">'
                "No recorded per-case false-denial data</text>"
            ],
        )
    series: list[tuple[str, str, list[float | None], list[tuple[float, float] | None]]] = []
    for system in systems:
        values: list[float | None] = []
        errors: list[tuple[float, float] | None] = []
        for case in cases:
            case_metric = next(
                (entry for entry in system.false_denial_by_case if entry.workload_case == case),
                None,
            )
            estimate = case_metric.false_denial if case_metric is not None else None
            if estimate is None or estimate.trials == 0 or estimate.rate is None:
                values.append(None)
                errors.append(None)
            else:
                values.append(estimate.rate)
                low = estimate.ci_low
                high = estimate.ci_high
                errors.append((low, high) if low is not None and high is not None else None)
        series.append(
            (
                system.system,
                colors.get(system.system, _CATEGORICAL_COLORS[-1]),
                values,
                errors,
            )
        )
    slot = max(82.0, len(systems) * 15.0)
    width = max(1040, int(150 + len(cases) * slot))
    return _bar_chart_svg(
        summary,
        title="False denial by workload case and system",
        description="Grouped bars of false-denial rates per workload edge-case type for "
        "each system with recorded 95% confidence interval whiskers; missing records are "
        "omitted and never treated as zero.",
        categories=cases,
        series=series,
        y_label="false denial rate",
        y_formatter=_rate_formatter,
        max_value=1.0,
        width=width,
    )


@dataclass(frozen=True)
class _LinePoint:
    x: int
    value: float
    ci_low: float | None = None
    ci_high: float | None = None


def _line_chart_svg(
    summary: ResultsSummary,
    *,
    title: str,
    description: str,
    x_values: list[int],
    x_label: str,
    series: list[tuple[str, str, list[_LinePoint]]],
    y_label: str,
    y_formatter: object,
    ratio: bool = False,
) -> str:
    if not callable(y_formatter):
        raise TypeError("y_formatter must be callable")
    width = 1040
    height = 580
    legend_lines, legend_end = _legend(
        [(name, color) for name, color, _ in series],
        x=80,
        y=52,
        max_width=width - 130,
        item_width=max(88.0, min(125.0, (width - 150) / max(1, len(series)))),
    )
    top = max(80.0, legend_end + 18)
    left = 84.0
    right = 30.0
    bottom = 86.0
    plot_w = width - left - right
    plot_h = height - top - bottom
    x0 = left
    y0 = top
    all_values = [point.value for _, _, points in series for point in points]
    all_values.extend(
        ci
        for _, _, points in series
        for point in points
        for ci in (point.ci_low, point.ci_high)
        if ci is not None
    )
    max_value = _nice_max(all_values, ratio=ratio)
    elements: list[str] = [
        '<defs><marker id="dot" markerWidth="1" markerHeight="1">'
        '<circle cx="0.5" cy="0.5" r="0.5" fill="#000"/>'
        "</marker></defs>"
    ]
    elements.extend(legend_lines)
    y_elements, _ = _axis_y(
        x0=x0,
        y0=y0,
        plot_w=plot_w,
        plot_h=plot_h,
        max_value=max_value,
        label=y_label,
        formatter=y_formatter,
    )
    elements.extend(y_elements)

    def x_position(value: int) -> float:
        if not x_values:
            return x0 + plot_w / 2
        low = min(x_values)
        high = max(x_values)
        if low == high:
            return x0 + plot_w / 2
        return x0 + 36 + (value - low) / (high - low) * (plot_w - 72)

    def y_position(value: float) -> float:
        if max_value <= 0:
            return y0 + plot_h
        return y0 + plot_h - (max(0.0, min(max_value, value)) / max_value) * plot_h

    for value in x_values:
        x = x_position(value)
        elements.append(
            f'<text x="{x:.1f}" y="{y0 + plot_h + 18:.1f}" text-anchor="middle" '
            'font-family="Inter, Arial, sans-serif" font-size="10" '
            f'fill="#4b5563">{value}</text>'
        )
    elements.append(
        f'<text x="{x0 + plot_w / 2:.1f}" y="{y0 + plot_h + 44:.1f}" '
        'text-anchor="middle" font-family="Inter, Arial, sans-serif" font-size="10" '
        f'fill="#4b5563">{_xml(x_label)}</text>'
    )
    if not series or not x_values:
        elements.append(
            f'<text x="{width / 2:.1f}" y="{height / 2:.1f}" text-anchor="middle" '
            'font-family="Inter, Arial, sans-serif" font-size="12" fill="#6b7280">'
            "No recorded data</text>"
        )
        return _svg_document(
            summary,
            title=title,
            description=description,
            width=width,
            height=height,
            body=elements,
        )
    for _name, color, points in series:
        by_x = {point.x: point for point in points}
        segments: list[list[_LinePoint]] = []
        current: list[_LinePoint] = []
        for x_value in x_values:
            point = by_x.get(x_value)
            if point is None:
                if current:
                    segments.append(current)
                    current = []
            else:
                current.append(point)
        if current:
            segments.append(current)
        for segment in segments:
            if len(segment) >= 2:
                path = " ".join(
                    f"{'M' if index == 0 else 'L'} {x_position(point.x):.1f} "
                    f"{y_position(point.value):.1f}"
                    for index, point in enumerate(segment)
                )
                elements.append(
                    f'<path d="{path}" fill="none" stroke="{_xml(color)}" '
                    'stroke-width="1.75" stroke-linejoin="round" stroke-linecap="round"/>'
                )
        for point in points:
            x = x_position(point.x)
            y = y_position(point.value)
            if point.ci_low is not None or point.ci_high is not None:
                low = point.ci_low if point.ci_low is not None else point.value
                high = point.ci_high if point.ci_high is not None else point.value
                low_y = y_position(low)
                high_y = y_position(high)
                elements.append(
                    f'<line x1="{x:.1f}" y1="{low_y:.1f}" x2="{x:.1f}" y2="{high_y:.1f}" '
                    f'stroke="{_xml(color)}" stroke-width="1.2"/>'
                    f'<line x1="{x - 3:.1f}" y1="{low_y:.1f}" x2="{x + 3:.1f}" '
                    f'y2="{low_y:.1f}" stroke="{_xml(color)}" stroke-width="1.2"/>'
                    f'<line x1="{x - 3:.1f}" y1="{high_y:.1f}" x2="{x + 3:.1f}" '
                    f'y2="{high_y:.1f}" stroke="{_xml(color)}" stroke-width="1.2"/>'
                )
            elements.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="2.8" fill="{_xml(color)}"/>')
    return _svg_document(
        summary,
        title=title,
        description=description,
        width=width,
        height=height,
        body=elements,
    )


def _observed_depths_latency(summary: ResultsSummary, suite: str) -> list[int]:
    return sorted(
        {
            entry.depth
            for system in summary.systems
            for entry in system.latency_by_depth
            if entry.suite == suite
        }
    )


def _observed_depths_tokens(summary: ResultsSummary, suite: str) -> list[int]:
    return sorted(
        {
            entry.depth
            for system in summary.systems
            for entry in system.token_bytes_by_depth
            if entry.suite == suite
        }
    )


def render_latency_svgs(summary: ResultsSummary) -> dict[str, str]:
    colors = _system_colors(summary)
    outputs: dict[str, str] = {}
    for suite in _observed_latency_suites(summary):
        depths = _observed_depths_latency(summary, suite)
        if not depths:
            continue
        safe_suite = _safe_id(suite)
        for which in ("p50", "p99"):
            series: list[tuple[str, str, list[_LinePoint]]] = []
            for system in summary.systems:
                points: list[_LinePoint] = []
                for entry in sorted(system.latency_by_depth, key=lambda item: item.depth):
                    if entry.suite != suite:
                        continue
                    if which == "p50":
                        points.append(_LinePoint(x=entry.depth, value=entry.p50_ns))
                    else:
                        points.append(
                            _LinePoint(
                                x=entry.depth,
                                value=entry.p99_ns,
                                ci_low=entry.p99_ci_low_ns,
                                ci_high=entry.p99_ci_high_ns,
                            )
                        )
                if points:
                    series.append(
                        (
                            system.system,
                            colors.get(system.system, _CATEGORICAL_COLORS[-1]),
                            points,
                        )
                    )
            title = f"{which} latency by chain depth · {suite}"
            description = (
                f"Line chart of {which} end-to-end latency by chain depth for suite {suite}. "
                + (
                    "Error bars show recorded p99 95% bootstrap confidence intervals."
                    if which == "p99"
                    else "No p50 confidence interval is recorded in the bundle."
                )
            )
            outputs[f"latency_{which}_{safe_suite}.svg"] = _line_chart_svg(
                summary,
                title=title,
                description=description,
                x_values=depths,
                x_label="chain depth",
                series=series,
                y_label=f"{which} latency",
                y_formatter=_format_ns,
                ratio=False,
            )
    return outputs


def render_token_size_svgs(summary: ResultsSummary) -> dict[str, str]:
    colors = _system_colors(summary)
    outputs: dict[str, str] = {}
    for suite in _observed_token_suites(summary):
        depths = _observed_depths_tokens(summary, suite)
        if not depths:
            continue
        series: list[tuple[str, str, list[_LinePoint]]] = []
        for system in summary.systems:
            points = [
                _LinePoint(x=entry.depth, value=entry.mean_bytes)
                for entry in sorted(system.token_bytes_by_depth, key=lambda item: item.depth)
                if entry.suite == suite
            ]
            if points:
                series.append(
                    (
                        system.system,
                        colors.get(system.system, _CATEGORICAL_COLORS[-1]),
                        points,
                    )
                )
        safe_suite = _safe_id(suite)
        outputs[f"token_bytes_{safe_suite}.svg"] = _line_chart_svg(
            summary,
            title=f"Token size by chain depth · {suite}",
            description=f"Line chart of mean serialized token bytes by chain depth for "
            f"suite {suite}. Recorded p50/p99 and per-hop deltas are in the LaTeX tables; "
            "missing records are omitted, not filled.",
            x_values=depths,
            x_label="chain depth",
            series=series,
            y_label="mean token bytes",
            y_formatter=_format_bytes,
            ratio=False,
        )
    return outputs


def render_adaptive_svg(summary: ResultsSummary) -> str | None:
    curves: list[AdaptiveCurve] = list(summary.adaptive)
    if not curves or not any(curve.points for curve in curves):
        return None
    colors = _system_colors(summary)
    budgets = sorted({point.queries for curve in curves for point in curve.points})
    if not budgets:
        return None
    width = 1040
    height = 580
    legend_items: list[tuple[str, str]] = []
    for curve in curves:
        label = curve.system + (f" · {curve.suite}" if curve.suite else "")
        legend_items.append((label, colors.get(curve.system, _CATEGORICAL_COLORS[-1])))
    legend_lines, legend_end = _legend(
        legend_items,
        x=80,
        y=52,
        max_width=width - 130,
        item_width=max(95.0, min(145.0, (width - 150) / max(1, len(curves)))),
    )
    top = max(80.0, legend_end + 18)
    left = 84.0
    right = 30.0
    bottom = 86.0
    plot_w = width - left - right
    plot_h = height - top - bottom
    x0 = left
    y0 = top
    elements: list[str] = []
    elements.extend(legend_lines)
    y_elements, _ = _axis_y(
        x0=x0,
        y0=y0,
        plot_w=plot_w,
        plot_h=plot_h,
        max_value=1.0,
        label="attacker success",
        formatter=_rate_formatter,
    )
    elements.extend(y_elements)

    def x_position(index: int) -> float:
        if len(budgets) == 1:
            return x0 + plot_w / 2
        return x0 + 48 + index * (plot_w - 96) / (len(budgets) - 1)

    def y_position(value: float) -> float:
        return y0 + plot_h - max(0.0, min(1.0, value)) * plot_h

    for index, budget in enumerate(budgets):
        x = x_position(index)
        elements.append(
            f'<text x="{x:.1f}" y="{y0 + plot_h + 18:.1f}" text-anchor="middle" '
            'font-family="Inter, Arial, sans-serif" font-size="10" '
            f'fill="#4b5563">{budget:,}</text>'
        )
    elements.append(
        f'<text x="{x0 + plot_w / 2:.1f}" y="{y0 + plot_h + 44:.1f}" '
        'text-anchor="middle" font-family="Inter, Arial, sans-serif" font-size="10" '
        'fill="#4b5563">query budget</text>'
    )
    for curve in curves:
        color = colors.get(curve.system, _CATEGORICAL_COLORS[-1])
        point_by_budget = {point.queries: point for point in curve.points}
        band_points: list[tuple[float, float, float]] = []
        line_points: list[tuple[float, float]] = []
        for index, budget in enumerate(budgets):
            point = point_by_budget.get(budget)
            if point is None or point.success.rate is None:
                continue
            x = x_position(index)
            low = point.success.ci_low
            high = point.success.ci_high
            line_points.append((x, y_position(point.success.rate)))
            if low is not None and high is not None:
                band_points.append((x, y_position(low), y_position(high)))
        if len(band_points) >= 2:
            upper = " ".join(
                f"{'M' if index == 0 else 'L'} {x:.1f} {high:.1f}"
                for index, (x, _low, high) in enumerate(band_points)
            )
            lower = " ".join(f"L {x:.1f} {low:.1f}" for x, low, _high in reversed(band_points))
            elements.append(
                f'<path d="{upper} {lower} Z" fill="{_xml(color)}" fill-opacity="0.14" '
                'stroke="none"/>'
            )
        if len(line_points) >= 2:
            path = " ".join(
                f"{'M' if index == 0 else 'L'} {x:.1f} {y:.1f}"
                for index, (x, y) in enumerate(line_points)
            )
            elements.append(
                f'<path d="{path}" fill="none" stroke="{_xml(color)}" stroke-width="1.75" '
                'stroke-linejoin="round" stroke-linecap="round"/>'
            )
        for x, y in line_points:
            elements.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="2.8" fill="{_xml(color)}"/>')
    return _svg_document(
        summary,
        title="Adaptive attacker success vs query budget",
        description="Lines of recorded attacker success rate against query budget per "
        "adaptive curve with shaded 95% confidence bands where recorded; no fitted points.",
        width=width,
        height=height,
        body=elements,
    )


def render_report_figures(summary: ResultsSummary) -> dict[str, str]:
    figures: dict[str, str] = {
        "detection_heatmap.svg": render_detection_heatmap_svg(summary),
        "detection_by_class.svg": render_detection_bars_svg(summary),
        "false_denial_by_system.svg": render_false_denial_systems_svg(summary),
        "false_denial_by_case.svg": render_false_denial_cases_svg(summary),
    }
    figures.update(render_latency_svgs(summary))
    figures.update(render_token_size_svgs(summary))
    adaptive = render_adaptive_svg(summary)
    if adaptive is not None:
        figures["adaptive_curves.svg"] = adaptive
    return figures


# ---------------------------------------------------------------------------
# Report documents (README, REPRODUCE, threats to validity)
# ---------------------------------------------------------------------------


def _run_command(summary: ResultsSummary) -> str:
    config = summary.config
    toggles = config.attack_toggles
    args: list[str] = [
        "uv",
        "run",
        "delegbench",
        "run",
        "--preset",
        config.workload_preset.value,
        "--systems",
        ",".join(config.systems),
        "--suites",
        ",".join(config.suites),
        "--seed",
        str(config.seed),
        "--n-seeds",
        str(config.n_seeds),
        "--depth",
        str(config.depth),
        "--fan-out",
        str(config.fan_out),
        "--narrowing-strategy",
        config.narrowing_strategy,
        "--attack-mode",
        toggles.mode,
    ]
    if toggles.mode == "selected" and toggles.selected:
        args.extend(["--select", ",".join(toggles.selected)])
    if toggles.include_adaptive:
        args.append("--include-adaptive")
        if toggles.adaptive_budgets:
            args.extend(
                ["--adaptive-budgets", ",".join(str(budget) for budget in toggles.adaptive_budgets)]
            )
    else:
        args.append("--no-adaptive")
    if toggles.include_post_freeze:
        args.append("--include-post-freeze")
    args.extend(["--results-dir", "results"])
    return shlex.join(args)


def _render_report_readme(
    summary: ResultsSummary,
    env: EnvInfo,
    *,
    tables: list[str],
    figures: list[str],
) -> str:
    config = summary.config
    reimplemented = [system.system for system in summary.systems if system.reimplementation]
    commit = env.git_commit or summary.provenance.git_commit or "unknown"
    system_lines = "\n".join(
        f"- `{system.system}` v{system.version}"
        + (" **(reimplementation: true)**" if system.reimplementation else "")
        for system in summary.systems
    )
    table_lines = "\n".join(f"- `tables/{name}`" for name in tables)
    figure_lines = "\n".join(f"- `figures/{name}`" for name in figures)
    return f"""# DelegBench report — {summary.provenance.run_id}

{SIMULATION_NOTE}

Generated from the real results bundle `{summary.provenance.run_id}`. Every table and
figure is rendered from `summary.json` plus provenance/environment metadata; nothing is
hardcoded or synthesized in this report.

## Provenance

- run id: `{summary.provenance.run_id}`
- generated at: `{summary.provenance.generated_at}`
- seeds: `{summary.seeds}`
- decisions: `{summary.provenance.n_decisions}`
- simulated: `{str(summary.provenance.simulated).lower()}`
- demo seed: `{str(summary.provenance.demo_seed).lower()}`
- git commit: `{commit}` (dirty: `{env.git_dirty}`)
- PQC backend: `{env.pqc_backend}` / liboqs `{env.liboqs_version}`
- host: `{env.hardware.cpu}` / `{env.os}` `{env.platform_arch}` / Python `{env.python_version}`
- systems:
{system_lines}

## Run configuration

- workload preset: `{config.workload_preset.value}`, depth `{config.depth}`,
  fan-out `{config.fan_out}`
- suites: `{config.suites}`
- seed: `{config.seed}` x `{config.n_seeds}` (recorded seeds `{summary.seeds}`)
- narrowing strategy: `{config.narrowing_strategy}`
- attack mode: `{config.attack_toggles.mode}`; adaptive: `{config.attack_toggles.include_adaptive}`;
  adaptive budgets: `{config.attack_toggles.adaptive_budgets}`; post-freeze included:
  `{config.attack_toggles.include_post_freeze}`

## LaTeX tables

{table_lines}
- `tables/provenance.tex` (provenance macros for captions)

Tables require `booktabs` and `graphicx`; `tables/provenance.tex` can be `\\input` before
the tables. Values marked `N/A` are missing or out-of-scope records, never passes and
never zero. `$^\\dagger$` marks adapters flagged `reimplementation: true`
({", ".join(f"`{name}`" for name in reimplemented) if reimplemented else "none in this run"}).

## Figures

{figure_lines}

SVG figures embed their run provenance in the SVG `<desc>` and footer. They match the
UI chart definitions: missing points are not interpolated and N/A cells are not plotted
as zero.

## Documents

- `REPRODUCE.md` — exact commands, seeds and pinned library versions for this run
- `THREATS_TO_VALIDITY.md` — threats-to-validity draft for this run
- project-wide guide: repository root `REPRODUCE.md`; project threats draft:
  `docs/threats_to_validity.md`
"""


def _render_reproduce(summary: ResultsSummary, env: EnvInfo) -> str:
    libraries = "\n".join(f"{name}=={version}" for name, version in sorted(env.libraries.items()))
    seeds = ", ".join(str(seed) for seed in summary.seeds)
    commit = env.git_commit or summary.provenance.git_commit or "unknown"
    host_line = (
        f"CPU `{env.hardware.cpu}` ({env.hardware.logical_cores} logical cores), "
        f"`{env.os}` `{env.os_release or ''}` `{env.platform_arch}`, "
        f"Python `{env.python_version}` ({env.python_implementation})"
    )
    return f"""# Reproduce DelegBench report — {summary.provenance.run_id}

This guide is generated with the report. The bundle records `env.json` with pinned
library versions, seeds, host details and the git commit. All result numbers in the
tables and figures come from this real harness bundle.

## Recorded provenance

- original run id: `{summary.provenance.run_id}`
- bundle generated at: `{summary.provenance.generated_at}`
- recorded seeds: `{seeds}` (`seed={summary.config.seed}`, `n_seeds={summary.config.n_seeds}`)
- decisions: `{summary.provenance.n_decisions}`
- simulated: `{str(summary.provenance.simulated).lower()}`
- git commit: `{commit}`; dirty at capture: `{env.git_dirty}`
- host: {host_line}
- PQC backend: `{env.pqc_backend}`, liboqs `{env.liboqs_version}`, profile `{env.profile}`
- suites: `{env.pqc_suites}`

## Exact command to regenerate the run

From the repository root of a clean clone (run `uv sync --locked` first):

```bash
{_run_command(summary)}
```

The new run gets a fresh timestamped `run_id`; all seeds, workload config, attacks,
systems and suites match the recorded run. The optional LLM attacker provider is not
stored in `RunConfig`; if the original run used `--llm-attacker`, pass the same
`--llm-provider MODULE:FACTORY` on the command line.

Capture the new run id and generate the same report artifacts:

```bash
RUN_LOG="$(mktemp)"
{_run_command(summary)} | tee "$RUN_LOG"
RUN_ID="$(sed -n 's/^run_id: //p' "$RUN_LOG")"
uv run delegbench report "$RUN_ID" --results-dir results
```

To regenerate this exact bundle's report (without re-running the harness):

```bash
uv run delegbench report {summary.provenance.run_id} --results-dir results
```

## Pinned versions recorded in `env.json`

```text
{libraries}
```

The repository lockfiles are `uv.lock` and `pnpm-lock.yaml`. PQC suite identifiers,
mechanism names and pinned versions are recorded in `env.json`; timing measurements are
host-specific and must not be extrapolated to other hardware.

## Expected artifacts

`tables/` contains `detection_by_attack.tex`, `false_denial.tex`,
`latency_by_depth.tex`, `token_size_by_depth.tex` and `provenance.tex`; `figures/`
contains SVG charts derived from the summary; `README.md`, `REPRODUCE.md` and
`THREATS_TO_VALIDITY.md` accompany them.

Deterministic fields (config, seeds, decisions, events modulo `t_wall_ns`, metrics)
reproduce on the same code and seeds. `run_id`, timestamps and host-measured latency
vary between runs. `env.json`'s `git_dirty` flag records whether the original bundle was
captured with uncommitted changes; a clean clone at the recorded commit is required for
byte-level code reproduction.
"""


_LatencyFields: Final[tuple[tuple[str, Callable[[LatencyByDepth], float]], ...]] = (
    ("p50", lambda entry: entry.p50_ns),
    ("p95", lambda entry: entry.p95_ns),
    ("p99", lambda entry: entry.p99_ns),
)
_TokenFields: Final[tuple[tuple[str, Callable[[TokenBytesByDepth], float]], ...]] = (
    ("mean", lambda entry: entry.mean_bytes),
    ("p50", lambda entry: entry.p50_bytes),
    ("p99", lambda entry: entry.p99_bytes),
)


def _numeric_losses[MetricKey](
    vdap_values: dict[MetricKey, float],
    other_values: dict[MetricKey, float],
    *,
    lower_is_better: bool,
) -> tuple[int, int, tuple[MetricKey, float, float] | None]:
    common = sorted(vdap_values.keys() & other_values.keys(), key=str)
    worse = [
        (key, vdap_values[key], other_values[key])
        for key in common
        if (
            other_values[key] < vdap_values[key]
            if lower_is_better
            else other_values[key] > vdap_values[key]
        )
    ]
    if not worse:
        return 0, len(common), None
    example = next((item for item in worse if item[2] > 0), worse[0])
    return len(worse), len(common), example


def _rate_value(estimate: RateEstimate | None) -> float | None:
    if estimate is None or estimate.trials == 0:
        return None
    return estimate.rate


def _latency_loss_line(vdap: SystemResult, other: SystemResult) -> str | None:
    parts: list[str] = []
    example_text = ""
    for label, getter in _LatencyFields:
        worse, common, example = _numeric_losses(
            {(entry.suite, entry.depth): getter(entry) for entry in vdap.latency_by_depth},
            {(entry.suite, entry.depth): getter(entry) for entry in other.latency_by_depth},
            lower_is_better=True,
        )
        if worse and example is not None:
            key, vdap_value, other_value = example
            parts.append(f"{label} {worse}/{common}")
            if not example_text:
                example_text = (
                    f"{label} {key[0]} depth {key[1]}: VDAP {_format_ns(vdap_value)} "
                    f"vs {_format_ns(other_value)}"
                )
    if not parts:
        return None
    return (
        f"- Latency (lower is better): slower than `{other.system}` in "
        f"{', '.join(parts)} comparable cells (example: {example_text})."
    )


def _token_loss_line(vdap: SystemResult, other: SystemResult) -> str | None:
    parts: list[str] = []
    example_text = ""
    for label, getter in _TokenFields:
        worse, common, example = _numeric_losses(
            {(entry.suite, entry.depth): getter(entry) for entry in vdap.token_bytes_by_depth},
            {(entry.suite, entry.depth): getter(entry) for entry in other.token_bytes_by_depth},
            lower_is_better=True,
        )
        if worse and example is not None:
            key, vdap_value, other_value = example
            parts.append(f"{label} {worse}/{common}")
            if not example_text:
                example_text = (
                    f"{label} {key[0]} depth {key[1]}: VDAP "
                    f"{_format_bytes_number(vdap_value)} B vs "
                    f"{_format_bytes_number(other_value)} B"
                )
    if not parts:
        return None
    return (
        f"- Token size (lower is better): smaller for `{other.system}` in "
        f"{', '.join(parts)} comparable cells (example: {example_text})."
    )


def _rate_loss_lines(
    summary: ResultsSummary,
    vdap: SystemResult,
    other: SystemResult,
) -> list[str]:
    lines: list[str] = []

    detection_pairs: list[tuple[str, RateEstimate | None, RateEstimate | None]] = [
        ("all-attacks", vdap.detection_all, other.detection_all),
        ("in-scope", vdap.detection_in_scope, other.detection_in_scope),
    ]
    other_by_attack = {metric.attack_id: metric for metric in other.by_attack}
    for metric in vdap.by_attack:
        match = other_by_attack.get(metric.attack_id)
        if match is not None:
            detection_pairs.extend(
                [
                    (
                        f"{metric.attack_id} all-attacks",
                        metric.all_attacks,
                        match.all_attacks,
                    ),
                    (
                        f"{metric.attack_id} in-scope",
                        metric.in_scope,
                        match.in_scope,
                    ),
                ]
            )
    detection_values: dict[str, float] = {}
    other_detection_values: dict[str, float] = {}
    for detection_label, vdap_estimate, other_estimate in detection_pairs:
        vdap_rate = _rate_value(vdap_estimate)
        other_rate = _rate_value(other_estimate)
        if vdap_rate is not None and other_rate is not None:
            detection_values[detection_label] = vdap_rate
            other_detection_values[detection_label] = other_rate
    detection_worse, detection_common, detection_example = _numeric_losses(
        detection_values,
        other_detection_values,
        lower_is_better=False,
    )
    if detection_worse and detection_example is not None:
        detection_label, detection_vdap, detection_other = detection_example
        lines.append(
            f"- Detection (higher is better): `{other.system}` exceeded VDAP in "
            f"{detection_worse}/{detection_common} comparable rate fields (example: "
            f"{detection_label}, VDAP {_pct(detection_vdap)}% vs "
            f"{_pct(detection_other)}%)."
        )

    false_denial_pairs: list[tuple[str, RateEstimate | None, RateEstimate | None]] = [
        ("overall", vdap.false_denial, other.false_denial)
    ]
    other_cases = {case.workload_case: case for case in other.false_denial_by_case}
    for case in vdap.false_denial_by_case:
        match_case = other_cases.get(case.workload_case)
        if match_case is not None:
            false_denial_pairs.append(
                (case.workload_case, case.false_denial, match_case.false_denial)
            )
    false_denial_values: dict[str, float] = {}
    other_false_denial_values: dict[str, float] = {}
    for case_label, vdap_estimate, other_estimate in false_denial_pairs:
        vdap_rate = _rate_value(vdap_estimate)
        other_rate = _rate_value(other_estimate)
        if vdap_rate is not None and other_rate is not None:
            false_denial_values[case_label] = vdap_rate
            other_false_denial_values[case_label] = other_rate
    denial_worse, denial_common, denial_example = _numeric_losses(
        false_denial_values,
        other_false_denial_values,
        lower_is_better=True,
    )
    if denial_worse and denial_example is not None:
        case_label, denial_vdap, denial_other = denial_example
        lines.append(
            f"- False denial (lower is better): `{other.system}` had fewer false "
            f"denials in {denial_worse}/{denial_common} comparable fields (example: "
            f"{case_label}, VDAP {_pct(denial_vdap)}% vs {_pct(denial_other)}%)."
        )

    if other.audit.ratio > vdap.audit.ratio:
        lines.append(
            f"- Audit completeness (higher is better): `{other.system}` "
            f"{_pct(other.audit.ratio)}% vs VDAP {_pct(vdap.audit.ratio)}%."
        )

    vdap_adaptive = {
        (curve.suite or "", point.queries): value
        for curve in summary.adaptive
        if curve.system == vdap.system
        for point in curve.points
        if (value := _rate_value(point.success)) is not None
    }
    other_adaptive = {
        (curve.suite or "", point.queries): value
        for curve in summary.adaptive
        if curve.system == other.system
        for point in curve.points
        if (value := _rate_value(point.success)) is not None
    }
    adaptive_worse, adaptive_common, adaptive_example = _numeric_losses(
        vdap_adaptive,
        other_adaptive,
        lower_is_better=True,
    )
    if adaptive_worse and adaptive_example is not None:
        adaptive_key, adaptive_vdap, adaptive_other = adaptive_example
        lines.append(
            f"- Adaptive attacker (lower success is better for the defender): "
            f"`{other.system}` succeeded less often in {adaptive_worse}/{adaptive_common} "
            f"comparable budget cells (example: suite `{adaptive_key[0] or 'unspecified'}`, "
            f"Q={adaptive_key[1]}, VDAP {_pct(adaptive_vdap)}% vs "
            f"{_pct(adaptive_other)}%)."
        )
    return lines


def _vdap_loss_lines(summary: ResultsSummary) -> list[str]:
    vdap = next((system for system in summary.systems if system.system == "vdap"), None)
    if vdap is None:
        return ["- No VDAP result is recorded in this bundle; no loss comparison is possible."]
    competitors = [system for system in summary.systems if system.system != vdap.system]
    if not competitors:
        return ["- No competitor result is recorded in this bundle; no VDAP loss is comparable."]

    lines: list[str] = []
    for other in competitors:
        for line in (
            _latency_loss_line(vdap, other),
            _token_loss_line(vdap, other),
        ):
            if line is not None:
                lines.append(line)
        lines.extend(_rate_loss_lines(summary, vdap, other))
    if not lines:
        return [
            "- No VDAP metric losses were recorded in this bundle across comparable "
            "detection, false-denial, audit-completeness, latency, token-size and "
            "adaptive fields."
        ]
    return lines


def _render_threats(summary: ResultsSummary, env: EnvInfo) -> str:
    reimplemented = [
        f"{system.system} v{system.version}"
        for system in summary.systems
        if system.reimplementation
    ]
    attack_classes = sorted(
        {str(metric.class_id) for system in summary.systems for metric in system.by_attack}
    )
    post_freeze = any(info.post_freeze for info in summary.attacks)
    aggregate_systems = [
        system.system
        for system in summary.systems
        if "aggregate_policy" in {str(cap) for cap in system.capabilities}
    ]
    reimplemented_lines = (
        "\n".join(f"- {name}" for name in reimplemented)
        if reimplemented
        else "- none of the recorded systems declared `reimplementation: true`"
    )
    vdap_losses = "\n".join(_vdap_loss_lines(summary))
    return f"""# Threats to validity — {summary.provenance.run_id}

{SIMULATION_NOTE}

## Author bias and benchmark independence

DelegBench's reference design (VDAP) was written by the same authors who authored the
benchmark. A perfect or favorable VDAP score is therefore not taken as self-validating
evidence on its own. Mitigations in this repository are structural: the N03 oracle does
not import any adapter, N10's attack suite is frozen and isolated from VDAP source,
N14's broken-verifier sanity matrix demonstrates that deliberately broken verifiers are
caught, and results report both all-attacks and in-scope views with VDAP losses reported
honestly rather than hidden. Readers should still treat relative results as a benchmark
authored by an interested party and inspect `docs/sanity_matrix.md`, `DECISIONS.md` and
the bundle itself.

## VDAP losses recorded in this bundle

{vdap_losses}

Losses above are derived from matching fields in `summary.json` (same suite/depth, attack,
workload case or adaptive budget); ties and N/A records are not losses. Lower latency,
token size, false denial and adaptive attacker success are better for the defender, while
higher detection and audit completeness are better. Non-PQC competitors serialize
classical-sized tokens even when a PQC suite is requested, so token-size gaps measure
serialized output under the requested suite rather than like-for-like post-quantum
security. Some competitor cells record zero latency or token bytes for failed or
delegation-denied requests; those raw values are compared as recorded, and false-denial
metrics provide the context for such denial paths. Host-only timing, small-sample and
workload limits still apply.

## Reimplementation fidelity

Systems marked `reimplementation: true` rebuild behavior from papers or documentation
rather than wrapping the original implementation. In this run:
{reimplemented_lines}

Unverified facts and omitted behavior are recorded in `DECISIONS.md` and the adapter
README files. Results for these adapters should not be assumed to match the original
protocols' production code or full feature set.

## Simulation versus production

This run is a seeded discrete-event simulation, not a deployment. Keys are generated and
held in memory only; no HSM, persistent key store, TLS termination, production network,
or real external agent is exercised. Gateway timings include the simulated network model
plus measured host verification time. No claim is made about production security,
availability, side channels, fault injection or memory compromise. Decisions and attack
attempts are deterministic functions of seeds, workload generation and the frozen attack
suite.

## Host-only PQC timings and hardware limits

PQC and latency measurements are host-only (`profile: {env.profile}`), captured on CPU
`{env.hardware.cpu}` (`{env.os}` `{env.os_release or ""}`, `{env.platform_arch}`, Python
`{env.python_version}`, `{env.pqc_backend}` with liboqs `{env.liboqs_version}`). They do
not extrapolate to edge devices or other hardware; run `pqc-bench --profile edge` on
target hardware before making such claims. PQC suites measure cryptographic agility,
sizes and timing, not resistance to a live quantum adversary.

## Limits of semantic-attack coverage and freezing

The frozen attack suite covers the N10 classes present in this run:
{", ".join(attack_classes) if attack_classes else "none"}. Post-freeze attacks were
`{"included and reported separately" if post_freeze else "not included"}`; attacks added
after the `attacks-frozen` tag are not part of the frozen comparison. Semantic
fragmentation applies only to systems claiming `aggregate_policy`
({", ".join(aggregate_systems) if aggregate_systems else "none in this run"}) and is
reported separately. Attacks are deterministic models, not an exhaustive natural-language
or open-ended adversary; classes whose required defense capability is unclaimed are N/A
and never counted as passes. Adaptive results are limited to the recorded query budgets
and strategy set.

## Statistical and workload limitations

This run uses seeds `{summary.seeds}` with `n_decisions = {summary.provenance.n_decisions}`.
Detection and false-denial rates are empirical estimates with Wilson 95% intervals; small
sample sizes produce wide intervals and N/A rows are not zero. Workload generation,
narrowing strategies and edge-case coverage bound the claims; changing the preset,
narrowing strategy, depth or fan-out can change results. Multiple comparisons across
systems/classes are descriptive and are not adjusted significance tests.

## Provenance and reproducibility

Provenance: run `{summary.provenance.run_id}`, generated at
`{summary.provenance.generated_at}`, git commit
`{env.git_commit or summary.provenance.git_commit or "unknown"}` (`git_dirty={env.git_dirty}`),
simulated=`true`. Pinned library versions, seeds and hardware details are recorded in
`env.json`; the exact reproduction commands are in the generated `REPRODUCE.md` and the
project root `REPRODUCE.md`.
"""


def generate_report(
    store: RunStore,
    run_id: str,
    output_dir: str | Path | None = None,
) -> ReportArtifacts:
    """Write LaTeX tables, SVG figures and report documents for ``run_id``.

    The source bundle must contain both ``summary.json`` and ``env.json`` so the
    report can carry provenance and pinned versions. All generated files are
    deterministic functions of those inputs.
    """

    summary = store.read_summary(run_id)
    if summary is None:
        raise FileNotFoundError(
            f"results bundle {run_id!r} has no readable summary.json under {store.root}"
        )
    env = store.read_env(run_id)
    if env is None:
        raise FileNotFoundError(
            f"results bundle {run_id!r} has no readable env.json under {store.root}"
        )
    output = Path(output_dir) if output_dir is not None else store.run_dir(run_id) / "report"
    tables_dir = output / "tables"
    figures_dir = output / "figures"
    tables_dir.mkdir(parents=True, exist_ok=True)
    figures_dir.mkdir(parents=True, exist_ok=True)

    table_contents: dict[str, str] = {
        "detection_by_attack.tex": (
            render_detection_latex(summary, in_scope=False)
            + render_detection_latex(summary, in_scope=True)
        ),
        "false_denial.tex": render_false_denial_latex(summary),
        "latency_by_depth.tex": render_latency_latex(summary),
        "token_size_by_depth.tex": render_token_size_latex(summary),
        "provenance.tex": render_provenance_latex(summary),
    }
    figure_contents = render_report_figures(summary)
    documents = {
        "README.md": _render_report_readme(
            summary,
            env,
            tables=list(table_contents),
            figures=list(figure_contents),
        ),
        "REPRODUCE.md": _render_reproduce(summary, env),
        "THREATS_TO_VALIDITY.md": _render_threats(summary, env),
    }

    table_paths: list[Path] = []
    for name, content in table_contents.items():
        path = tables_dir / name
        path.write_text(content, encoding="utf-8", newline="\n")
        table_paths.append(path)
    figure_paths: list[Path] = []
    for name, content in figure_contents.items():
        path = figures_dir / name
        path.write_text(content, encoding="utf-8", newline="\n")
        figure_paths.append(path)
    document_paths: list[Path] = []
    for name, content in documents.items():
        path = output / name
        path.write_text(content, encoding="utf-8", newline="\n")
        document_paths.append(path)

    all_files = sorted((*table_paths, *figure_paths, *document_paths), key=lambda path: str(path))
    return ReportArtifacts(
        run_id=run_id,
        output_dir=output,
        tables=tuple(sorted(table_paths, key=lambda path: path.name)),
        figures=tuple(sorted(figure_paths, key=lambda path: path.name)),
        documents=tuple(sorted(document_paths, key=lambda path: path.name)),
        files=tuple(all_files),
    )
