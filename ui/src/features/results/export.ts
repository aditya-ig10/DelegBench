import type { ResultsSummary } from "@/api/client";

import {
  buildCapabilityMatrix,
  buildComparisonMetrics,
  buildDashboardTiles,
  buildDetectionHeatmap,
  buildFalseDenialByCase,
  buildLeaderboard,
  buildSecurityScores,
  formatPercent,
  isNaRate,
  type LeaderboardRow,
  type RateEstimate,
} from "@/features/results/model";

export interface SeedScopeOptions {
  /** True when the exported metrics were recomputed from decisions for the subset. */
  derivedFromDecisions?: boolean;
}

export interface SeedScope {
  selectedSeeds: number[];
  allSeeds: number[];
  isSubset: boolean;
  derivedFromDecisions: boolean;
  note: string;
}

export const SEED_SCOPE_ALL = "all_seeds";
export const SEED_SCOPE_DERIVED = "subset_decisions_derived";
export const SEED_SCOPE_METADATA_ONLY = "subset_metadata_only";

export function describeSeedScope(
  summary: ResultsSummary,
  selectedSeeds?: number[],
  options: SeedScopeOptions = {},
): SeedScope {
  const allSeeds = [...summary.seeds];
  const chosen = selectedSeeds ?? allSeeds;
  const chosenSet = new Set(chosen);
  const selected = allSeeds.filter((seed) => chosenSet.has(seed));
  const isSubset = selected.length !== allSeeds.length || options.derivedFromDecisions === true;
  const derivedFromDecisions = isSubset && options.derivedFromDecisions === true;
  let note: string;
  if (!isSubset) {
    note = "All run seeds selected; metrics are read directly from the run summary.";
  } else if (derivedFromDecisions) {
    note =
      "Seed subset active: detection (all and in-scope), false denial (total and by workload case), latency percentiles and token-size statistics were recomputed in the browser from paged GET /runs/{id}/decisions records for the selected seeds, using the same definitions as the harness. p99 latency bootstrap CIs, audit completeness, revocation metrics and adaptive attack curves are not recomputed and are reported as N/A or omitted.";
  } else {
    note =
      "Seed filter narrows export provenance only. Summary aggregates were computed by the harness across all recorded seeds; the bundle has no per-seed breakdown.";
  }
  return {
    selectedSeeds: selected,
    allSeeds,
    isSubset,
    derivedFromDecisions,
    note,
  };
}

export function describeSeedScopeValue(scope: SeedScope): string {
  if (!scope.isSubset) {
    return SEED_SCOPE_ALL;
  }
  return scope.derivedFromDecisions ? SEED_SCOPE_DERIVED : SEED_SCOPE_METADATA_ONLY;
}

function csvEscape(value: string | number | boolean | null | undefined): string {
  if (value == null) {
    return "";
  }
  const text = String(value);
  if (/[",\r\n]/.test(text)) {
    return `"${text.replace(/"/g, '""')}"`;
  }
  return text;
}

function rawNumber(value: number | null | undefined): string {
  if (value == null || !Number.isFinite(value)) {
    return "";
  }
  return String(value);
}

export const CSV_COLUMNS = [
  "run_id",
  "system",
  "version",
  "reimplementation",
  "detection_all_successes",
  "detection_all_trials",
  "detection_all_rate",
  "detection_all_ci_low",
  "detection_all_ci_high",
  "detection_in_scope_successes",
  "detection_in_scope_trials",
  "detection_in_scope_rate",
  "detection_in_scope_ci_low",
  "detection_in_scope_ci_high",
  "false_denial_successes",
  "false_denial_trials",
  "false_denial_rate",
  "false_denial_ci_low",
  "false_denial_ci_high",
  "audit_complete",
  "audit_ratio",
  "capabilities",
  "provenance_seeds",
  "seed_scope",
] as const;

function rateColumns(estimate: RateEstimate | null): Array<string | number> {
  if (!estimate || isNaRate(estimate)) {
    return ["", "", "", "", ""];
  }
  return [
    estimate.successes,
    estimate.trials,
    rawNumber(estimate.rate),
    rawNumber(estimate.ci_low),
    rawNumber(estimate.ci_high),
  ];
}

export function buildResultsCsv(
  summary: ResultsSummary,
  selectedSeeds?: number[],
  options: SeedScopeOptions = {},
): string {
  const scope = describeSeedScope(summary, selectedSeeds, options);
  const seedsValue = scope.selectedSeeds.join(";");
  const scopeValue = describeSeedScopeValue(scope);
  const auditAvailable = !scope.derivedFromDecisions;
  const rows: string[] = [CSV_COLUMNS.join(",")];
  for (const system of summary.systems) {
    const detection = rateColumns(system.detection_all);
    const inScope = rateColumns(system.detection_in_scope ?? null);
    const falseDenial = rateColumns(system.false_denial);
    const fields: Array<string | number | boolean | null> = [
      summary.run_id,
      system.system,
      system.version,
      system.reimplementation,
      ...detection,
      ...inScope,
      ...falseDenial,
      auditAvailable ? system.audit.complete : "",
      auditAvailable ? rawNumber(system.audit.ratio) : "",
      [...system.capabilities].join(";"),
      seedsValue,
      scopeValue,
    ];
    rows.push(fields.map(csvEscape).join(","));
  }
  return rows.join("\n");
}

export function buildResultsJson(
  summary: ResultsSummary,
  selectedSeeds?: number[],
  options: SeedScopeOptions = {},
): string {
  const scope = describeSeedScope(summary, selectedSeeds, options);
  const derived = scope.derivedFromDecisions;
  const exportedSystems = summary.systems.map((system) => {
    if (!derived) {
      return system;
    }
    // Audit and revocation cannot be recomputed from decisions; never present
    // the all-seed values next to subset-filtered metrics.
    return {
      ...system,
      audit: null,
      revocation: null,
    };
  });
  const payload = {
    format: "delegbench.results.export.v1",
    run_id: summary.run_id,
    generated_at: summary.generated_at,
    seed_scope: scope,
    provenance: summary.provenance,
    config: summary.config,
    seeds: scope.selectedSeeds,
    systems: exportedSystems,
    adaptive: derived ? null : (summary.adaptive ?? []),
    attacks: summary.attacks ?? [],
    derived: {
      leaderboard: buildLeaderboard(summary, { auditAvailable: !derived }),
      detection_classes: buildDetectionHeatmap(summary),
      false_denial_by_case: buildFalseDenialByCase(summary),
      security_scores: buildSecurityScores(summary),
      capability_matrix: buildCapabilityMatrix(summary),
      dashboard_tiles: buildDashboardTiles(summary),
      comparison_metrics: buildComparisonMetrics(summary),
    },
    ...(derived
      ? {
          not_recomputed: [
            "latency p99 bootstrap confidence intervals",
            "audit completeness",
            "revocation metrics",
            "adaptive attack curves",
          ],
        }
      : {}),
  };
  return JSON.stringify(payload, null, 2);
}

function latexEscape(value: string): string {
  return value
    .replace(/\\/g, "\\textbackslash{}")
    .replace(/([&%$#_{}])/g, "\\$1")
    .replace(/~/g, "\\textasciitilde{}")
    .replace(/\^/g, "\\textasciicircum{}");
}

function latexEstimate(estimate: RateEstimate | null): string {
  if (!estimate || isNaRate(estimate) || estimate.rate == null) {
    return "N/A";
  }
  const rate = `${(estimate.rate * 100).toFixed(1)}\\%`;
  if (estimate.ci_low == null || estimate.ci_high == null) {
    return rate;
  }
  return `${rate} [${(estimate.ci_low * 100).toFixed(1)}, ${(estimate.ci_high * 100).toFixed(1)}]`;
}

function latexRow(row: LeaderboardRow): string {
  const name = `${latexEscape(row.system)}${row.reimplementation ? "$^\\dagger$" : ""}`;
  const detection = latexEstimate(row.detectionAll);
  const inScope = latexEstimate(row.detectionInScope);
  const falseDenial = latexEstimate(row.falseDenial);
  const audit = row.auditRatio == null ? "N/A" : formatPercent(row.auditRatio);
  return `${name} & ${detection} & ${inScope} & ${falseDenial} & ${audit} \\\\`;
}

export function buildLatexTable(
  summary: ResultsSummary,
  selectedSeeds?: number[],
  options: SeedScopeOptions = {},
): string {
  const scope = describeSeedScope(summary, selectedSeeds, options);
  const rows = buildLeaderboard(summary, { auditAvailable: !scope.derivedFromDecisions });
  const hasReimplementation = rows.some((row) => row.reimplementation);
  const provenance = summary.provenance;
  const lines: string[] = [
    `% DelegBench results table — run ${provenance.run_id}`,
    `% seeds: ${scope.selectedSeeds.join(", ") || "none"} (all run seeds: ${provenance.seeds.join(", ")})`,
    `% n_decisions: ${provenance.n_decisions}`,
    `% generated_at: ${provenance.generated_at}`,
    `% simulated: ${String(provenance.simulated)}`,
    `% seed_scope: ${describeSeedScopeValue(scope)}${scope.isSubset ? ` — ${scope.note}` : ""}`,
    "\\begin{tabular}{lcccc}",
    "\\toprule",
    "System & Detection (all) & Detection (in-scope) & False denial & Audit ratio \\\\",
    "\\midrule",
    ...rows.map(latexRow),
    "\\bottomrule",
    "\\end{tabular}",
  ];
  if (hasReimplementation) {
    lines.push("\\par\\smallskip\\noindent$^\\dagger$ Reimplementation (not the original implementation).");
  }
  return lines.join("\n");
}

export function buildExportFilename(summary: ResultsSummary, extension: string): string {
  const safeRun = summary.run_id.replace(/[^A-Za-z0-9._-]+/g, "_");
  return `delegbench-${safeRun}.${extension}`;
}

export function downloadBlob(filename: string, blob: Blob): void {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.rel = "noopener";
  anchor.style.display = "none";
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 0);
}

export function downloadText(filename: string, text: string, mimeType: string): void {
  downloadBlob(filename, new Blob([text], { type: mimeType }));
}

export async function copyTextToClipboard(text: string): Promise<void> {
  if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(text);
    return;
  }
  if (typeof document !== "undefined") {
    const textarea = document.createElement("textarea");
    textarea.value = text;
    textarea.setAttribute("readonly", "true");
    textarea.style.position = "fixed";
    textarea.style.opacity = "0";
    document.body.appendChild(textarea);
    textarea.select();
    try {
      if (typeof document.execCommand === "function" && document.execCommand("copy")) {
        return;
      }
    } finally {
      textarea.remove();
    }
  }
  throw new Error("Clipboard API is unavailable in this browser.");
}

const SVG_STYLE_PROPERTIES = [
  "fill",
  "fill-opacity",
  "stroke",
  "stroke-opacity",
  "stroke-width",
  "stroke-dasharray",
  "stroke-linecap",
  "stroke-linejoin",
  "opacity",
  "font-family",
  "font-size",
  "font-weight",
  "text-anchor",
  "dominant-baseline",
  "letter-spacing",
] as const;

const MIN_EXPORTABLE_SVG_EDGE = 48;

function svgDimensions(svg: SVGSVGElement): { width: number; height: number } {
  const rect = svg.getBoundingClientRect();
  const attrWidth = Number(svg.getAttribute("width"));
  const attrHeight = Number(svg.getAttribute("height"));
  const viewBox = svg.getAttribute("viewBox")?.split(/[\s,]+/).map(Number) ?? [];
  const viewBoxWidth = viewBox.length === 4 && Number.isFinite(viewBox[2]) ? viewBox[2] : 0;
  const viewBoxHeight = viewBox.length === 4 && Number.isFinite(viewBox[3]) ? viewBox[3] : 0;
  return {
    width: rect.width || (Number.isFinite(attrWidth) ? attrWidth : 0) || viewBoxWidth || 0,
    height: rect.height || (Number.isFinite(attrHeight) ? attrHeight : 0) || viewBoxHeight || 0,
  };
}

/** Pick the largest SVG in the container so icon glyphs are never exported. */
function pickChartSvg(element: HTMLElement): SVGSVGElement | null {
  const candidates: SVGSVGElement[] = [];
  if (element.matches("svg")) {
    candidates.push(element as unknown as SVGSVGElement);
  }
  candidates.push(...Array.from(element.querySelectorAll("svg")));
  let best: SVGSVGElement | null = null;
  let bestArea = 0;
  for (const svg of candidates) {
    const { width, height } = svgDimensions(svg);
    if (width < MIN_EXPORTABLE_SVG_EDGE || height < MIN_EXPORTABLE_SVG_EDGE) {
      continue;
    }
    const area = width * height;
    if (area > bestArea) {
      best = svg;
      bestArea = area;
    }
  }
  return best;
}

function cloneSvgWithInlineStyles(svg: SVGSVGElement): SVGSVGElement {
  const clone = svg.cloneNode(true) as SVGSVGElement;
  if (typeof window === "undefined" || typeof window.getComputedStyle !== "function") {
    return clone;
  }
  const originals: Element[] = [svg, ...Array.from(svg.querySelectorAll("*"))];
  const clones: Element[] = [clone, ...Array.from(clone.querySelectorAll("*"))];
  originals.forEach((original, index) => {
    const target = clones[index];
    if (!target) {
      return;
    }
    const computed = window.getComputedStyle(original);
    for (const property of SVG_STYLE_PROPERTIES) {
      const value = computed.getPropertyValue(property);
      if (value) {
        (target as SVGElement).style.setProperty(property, value);
      }
    }
  });
  return clone;
}

function serializeElementSvg(
  element: HTMLElement,
): { svgText: string; width: number; height: number } | null {
  const svg = pickChartSvg(element);
  if (!svg) {
    return null;
  }
  const clone = cloneSvgWithInlineStyles(svg);
  const { width: rawWidth, height: rawHeight } = svgDimensions(svg);
  const width = Math.max(1, Math.round(rawWidth || 640));
  const height = Math.max(1, Math.round(rawHeight || 360));
  clone.setAttribute("xmlns", "http://www.w3.org/2000/svg");
  clone.setAttribute("width", String(width));
  clone.setAttribute("height", String(height));
  if (!clone.getAttribute("viewBox")) {
    clone.setAttribute("viewBox", `0 0 ${width} ${height}`);
  }
  return {
    svgText: new XMLSerializer().serializeToString(clone),
    width,
    height,
  };
}

function resolveBackground(element: HTMLElement): string | null {
  let node: HTMLElement | null = element;
  while (node) {
    const background = getComputedStyle(node).backgroundColor;
    if (background && background !== "transparent" && background !== "rgba(0, 0, 0, 0)") {
      return background;
    }
    node = node.parentElement;
  }
  return null;
}

function loadImage(url: string): Promise<HTMLImageElement> {
  return new Promise((resolve, reject) => {
    const image = new Image();
    image.onload = () => resolve(image);
    image.onerror = () => reject(new Error("Could not rasterize chart SVG."));
    image.src = url;
  });
}

function canvasToPngBlob(canvas: HTMLCanvasElement): Promise<Blob | null> {
  return new Promise((resolve) => {
    canvas.toBlob((blob) => resolve(blob), "image/png");
  });
}

const PNG_SCALE = 2;

export async function exportElementAsPng(
  element: HTMLElement,
  baseName: string,
): Promise<"png" | "svg"> {
  const svgInfo = serializeElementSvg(element);
  if (!svgInfo) {
    throw new Error("No chart SVG found to export.");
  }
  const { svgText, width, height } = svgInfo;
  try {
    const svgBlob = new Blob([svgText], { type: "image/svg+xml;charset=utf-8" });
    const svgUrl = URL.createObjectURL(svgBlob);
    try {
      const image = await loadImage(svgUrl);
      const canvas = document.createElement("canvas");
      canvas.width = width * PNG_SCALE;
      canvas.height = height * PNG_SCALE;
      const context = canvas.getContext("2d");
      if (!context) {
        throw new Error("2D canvas unavailable.");
      }
      context.setTransform(PNG_SCALE, 0, 0, PNG_SCALE, 0, 0);
      const background = resolveBackground(element);
      if (background) {
        context.fillStyle = background;
        context.fillRect(0, 0, width, height);
      }
      context.drawImage(image, 0, 0, width, height);
      const blob = await canvasToPngBlob(canvas);
      if (!blob) {
        throw new Error("PNG encoding failed.");
      }
      downloadBlob(`${baseName}.png`, blob);
      return "png";
    } finally {
      URL.revokeObjectURL(svgUrl);
    }
  } catch {
    downloadText(`${baseName}.svg`, svgText, "image/svg+xml;charset=utf-8");
    return "svg";
  }
}

export interface ChartExportTarget {
  title: string;
  element: HTMLElement;
}

/** Enumerate chart frames inside the active tab so the global PNG menu can list them. */
export function collectChartTargets(root: HTMLElement | null): ChartExportTarget[] {
  if (!root) {
    return [];
  }
  const wrappers = Array.from(root.querySelectorAll<HTMLElement>("[data-chart-export='true']"));
  return wrappers.map((element) => {
    const heading = element.querySelector("h3");
    const title = heading?.textContent?.trim() || "chart";
    return { title, element };
  });
}

