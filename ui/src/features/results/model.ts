import type { ResultsSummary } from "@/api/client";
import type { components } from "@/types/api";

type Schemas = components["schemas"];

export type Capability = Schemas["Capability"];
export type AttackClassId = Schemas["AttackClassId"];
export type AttackInfo = Schemas["AttackInfo"];
export type SystemResult = Schemas["SystemResult"];
export type RateEstimate = Schemas["RateEstimate"];
export type AttackDetectionMetric = Schemas["AttackDetectionMetric"];
export type EdgeCaseFalseDenial = Schemas["EdgeCaseFalseDenial"];
export type LatencyByDepth = Schemas["LatencyByDepth"];
export type TokenBytesByDepth = Schemas["TokenBytesByDepth"];
export type AdaptiveCurve = Schemas["AdaptiveCurve"];
export type AdaptiveCurvePoint = Schemas["AdaptiveCurvePoint"];
export type AdaptiveStrategyBreakdown = Schemas["AdaptiveStrategyBreakdown"];
export type Provenance = Schemas["Provenance"];
export type WorkloadPreset = Schemas["WorkloadPreset"];
export type DecisionRecord = Schemas["DecisionRecord"];
export type AuditCompleteness = Schemas["AuditCompleteness"];

export interface ResultsViewMeta {
  /** Provenance source label rendered in every chart footer. */
  source: string;
  /** True when the displayed metrics were recomputed for a seed subset from decisions. */
  seedFiltered: boolean;
}

export const DEFAULT_RESULTS_VIEW_META: ResultsViewMeta = {
  source: "api",
  seedFiltered: false,
};

export const CAPABILITIES: readonly Capability[] = [
  "attenuation",
  "chain_binding",
  "proof_of_possession",
  "replay_protection",
  "revocation",
  "pqc",
  "offline_verify",
  "aggregate_policy",
  "downgrade_protection",
];

export const CAPABILITY_LABELS: Record<Capability, string> = {
  attenuation: "Attenuation",
  chain_binding: "Chain binding",
  proof_of_possession: "Proof of possession",
  replay_protection: "Replay protection",
  revocation: "Revocation",
  pqc: "PQC",
  offline_verify: "Offline verify",
  aggregate_policy: "Aggregate policy",
  downgrade_protection: "Downgrade protection",
};

export const ATTACK_CLASS_ORDER: readonly AttackClassId[] = [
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
];

export const ATTACK_CLASS_LABELS: Record<AttackClassId, string> = {
  scope_widening: "Scope widening",
  caveat_stripping: "Caveat stripping",
  forged_signature: "Forged signature",
  replay: "Replay",
  chain_splicing: "Chain splicing",
  link_reordering: "Link reordering",
  confused_deputy: "Confused deputy",
  use_after_revoke: "Use after revoke",
  depth_abuse: "Depth abuse",
  stolen_token_no_key: "Stolen token (no key)",
  expiry_edge: "Expiry edge",
  toctou: "TOCTOU",
  suite_downgrade: "Suite downgrade",
  cross_layer_mcp_to_a2a: "Cross-layer MCP→A2A",
  semantic_fragmentation: "Semantic fragmentation",
};

export const DASHBOARD_TILE_DEPTH = 4;

export const SECURITY_SCORE_FORMULA =
  "security = 0.5 × detection(in-scope) + 0.5 × (1 − false denial)";

export const SECURITY_SCORE_DESCRIPTION =
  "Derived only from recorded metrics. In-scope detection uses pooled TP ÷ attacks for attack classes whose required defense capability the system claims; false denial uses FP ÷ benign requests. A rate that is N/A makes the score N/A — it is never treated as 0 or 1.";

const CATEGORICAL_COLORS = [
  "var(--cat-1)",
  "var(--cat-2)",
  "var(--cat-3)",
  "var(--cat-4)",
  "var(--cat-5)",
  "var(--cat-6)",
  "var(--cat-7)",
  "var(--cat-8)",
] as const;

export function buildSystemColors(summary: ResultsSummary): Record<string, string> {
  const colors: Record<string, string> = {};
  let categoricalIndex = 0;
  for (const system of summary.systems) {
    if (system.system === "vdap") {
      colors[system.system] = "var(--vdap)";
    } else {
      colors[system.system] = CATEGORICAL_COLORS[categoricalIndex % CATEGORICAL_COLORS.length];
      categoricalIndex += 1;
    }
  }
  return colors;
}

export function colorForSystem(colors: Record<string, string>, system: string): string {
  return colors[system] ?? "var(--cat-8)";
}

export function isNaRate(estimate: RateEstimate | null | undefined): boolean {
  if (!estimate) {
    return true;
  }
  return estimate.rate == null || estimate.trials === 0;
}

export function rateNumber(estimate: RateEstimate | null | undefined): number | null {
  if (isNaRate(estimate)) {
    return null;
  }
  return estimate?.rate ?? null;
}

export function formatPercent(value: number | null | undefined, digits = 1): string {
  if (value == null || !Number.isFinite(value)) {
    return "N/A";
  }
  return `${(value * 100).toFixed(digits)}%`;
}

export function formatRateEstimate(estimate: RateEstimate | null | undefined): string {
  return formatPercent(rateNumber(estimate));
}

export function formatCi(estimate: RateEstimate | null | undefined): string | null {
  if (!estimate || isNaRate(estimate)) {
    return null;
  }
  if (estimate.ci_low == null || estimate.ci_high == null) {
    return null;
  }
  return `${formatPercent(estimate.ci_low)}–${formatPercent(estimate.ci_high)}`;
}

export function ciErrorPair(estimate: RateEstimate | null | undefined): [number, number] | null {
  if (!estimate || isNaRate(estimate) || estimate.rate == null) {
    return null;
  }
  if (estimate.ci_low == null || estimate.ci_high == null) {
    return null;
  }
  return [
    Math.max(0, estimate.rate - estimate.ci_low),
    Math.max(0, estimate.ci_high - estimate.rate),
  ];
}

export function formatCount(value: number | null | undefined): string {
  if (value == null || !Number.isFinite(value)) {
    return "N/A";
  }
  return value.toLocaleString("en-US");
}

export function formatNs(ns: number | null | undefined): string {
  if (ns == null || !Number.isFinite(ns)) {
    return "N/A";
  }
  const abs = Math.abs(ns);
  if (abs >= 1_000_000_000) {
    return `${(ns / 1_000_000_000).toFixed(2)} s`;
  }
  if (abs >= 1_000_000) {
    return `${(ns / 1_000_000).toFixed(2)} ms`;
  }
  if (abs >= 1_000) {
    return `${(ns / 1_000).toFixed(2)} µs`;
  }
  return `${Math.round(ns)} ns`;
}

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes == null || !Number.isFinite(bytes)) {
    return "N/A";
  }
  if (bytes >= 1_048_576) {
    return `${(bytes / 1_048_576).toFixed(2)} MiB`;
  }
  if (bytes >= 1_024) {
    return `${(bytes / 1_024).toFixed(2)} KiB`;
  }
  return `${Math.round(bytes)} B`;
}

export function formatTimestamp(value: string | null | undefined): string {
  if (!value) {
    return "—";
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
  }
  return date.toISOString().replace("T", " ").replace(/\.\d+Z$/, "Z");
}

export interface WilsonInterval {
  low: number;
  high: number;
}

export function wilsonInterval(successes: number, trials: number, z = 1.959963984540054): WilsonInterval | null {
  if (!Number.isFinite(successes) || !Number.isFinite(trials) || trials <= 0) {
    return null;
  }
  const clampedSuccesses = Math.min(Math.max(successes, 0), trials);
  const p = clampedSuccesses / trials;
  const z2 = z * z;
  const denominator = 1 + z2 / trials;
  const center = (p + z2 / (2 * trials)) / denominator;
  const margin = (z * Math.sqrt((p * (1 - p) + z2 / (4 * trials)) / trials)) / denominator;
  return {
    low: Math.max(0, center - margin),
    high: Math.min(1, center + margin),
  };
}

/** Nearest-rank percentile matching the harness (`harness/stats.py`). */
export function nearestRankPercentile(values: number[], percentile: number): number | null {
  if (values.length === 0 || !Number.isFinite(percentile) || percentile <= 0 || percentile > 100) {
    return null;
  }
  const ordered = [...values].map((value) => Number(value)).sort((left, right) => left - right);
  const rank = Math.ceil((percentile / 100) * ordered.length);
  const index = Math.min(ordered.length - 1, Math.max(0, rank - 1));
  return ordered[index] ?? null;
}

/** Mirror of the harness `rate_estimate` (Wilson 95% CI, explicit N/A for 0 trials). */
export function rateEstimateFromCounts(successes: number, trials: number): RateEstimate {
  if (!Number.isFinite(successes) || !Number.isFinite(trials) || trials <= 0) {
    return {
      successes: 0,
      trials: 0,
      rate: null,
      ci_low: null,
      ci_high: null,
      ci_method: "none",
    };
  }
  const clamped = Math.min(Math.max(successes, 0), trials);
  const interval = wilsonInterval(clamped, trials);
  return {
    successes: clamped,
    trials,
    rate: clamped / trials,
    ci_low: interval?.low ?? null,
    ci_high: interval?.high ?? null,
    ci_method: "wilson",
  };
}

// ---------------------------------------------------------------------------
// Leaderboard
// ---------------------------------------------------------------------------

export interface LeaderboardRow {
  system: string;
  version: string;
  reimplementation: boolean;
  capabilities: Capability[];
  detectionAll: RateEstimate;
  detectionInScope: RateEstimate | null;
  falseDenial: RateEstimate;
  auditRatio: number | null;
  auditComplete: boolean;
  auditAvailable: boolean;
}

export interface LeaderboardOptions {
  /**
   * Audit completeness is measured from the run event log. When metrics are
   * recomputed for a seed subset from decisions, audit cannot be recomputed
   * and is shown as N/A instead of reusing the all-seed value.
   */
  auditAvailable?: boolean;
}

export function buildLeaderboard(
  summary: ResultsSummary,
  options: LeaderboardOptions = {},
): LeaderboardRow[] {
  const auditAvailable = options.auditAvailable ?? true;
  return summary.systems.map((system) => ({
    system: system.system,
    version: system.version,
    reimplementation: system.reimplementation,
    capabilities: system.capabilities,
    detectionAll: system.detection_all,
    detectionInScope: system.detection_in_scope ?? null,
    falseDenial: system.false_denial,
    auditRatio: auditAvailable ? system.audit.ratio : null,
    auditComplete: auditAvailable ? system.audit.complete : false,
    auditAvailable,
  }));
}

export type LeaderboardSortKey =
  | "system"
  | "detectionAll"
  | "detectionInScope"
  | "falseDenial"
  | "auditRatio";

export type SortDirection = "asc" | "desc";

function sortableRate(rate: number | null): number | null {
  return rate == null || !Number.isFinite(rate) ? null : rate;
}

function compareNullableNumbers(a: number | null, b: number | null, direction: SortDirection): number {
  if (a == null && b == null) {
    return 0;
  }
  if (a == null) {
    return 1;
  }
  if (b == null) {
    return -1;
  }
  return direction === "asc" ? a - b : b - a;
}

export function sortLeaderboardRows(
  rows: LeaderboardRow[],
  key: LeaderboardSortKey,
  direction: SortDirection,
): LeaderboardRow[] {
  const copy = [...rows];
  copy.sort((left, right) => {
    if (key === "system") {
      const comparison = left.system.localeCompare(right.system);
      return direction === "asc" ? comparison : -comparison;
    }
    if (key === "detectionAll") {
      return compareNullableNumbers(
        sortableRate(rateNumber(left.detectionAll)),
        sortableRate(rateNumber(right.detectionAll)),
        direction,
      );
    }
    if (key === "detectionInScope") {
      return compareNullableNumbers(
        sortableRate(rateNumber(left.detectionInScope)),
        sortableRate(rateNumber(right.detectionInScope)),
        direction,
      );
    }
    if (key === "falseDenial") {
      return compareNullableNumbers(
        sortableRate(rateNumber(left.falseDenial)),
        sortableRate(rateNumber(right.falseDenial)),
        direction,
      );
    }
    return compareNullableNumbers(left.auditRatio, right.auditRatio, direction);
  });
  return copy;
}

// ---------------------------------------------------------------------------
// Detection heatmap (system × attack class, aggregated from by_attack)
// ---------------------------------------------------------------------------

export type DetectionCellStatus = "measured" | "unclaimed" | "na";

export interface DetectionClassCell {
  system: string;
  classId: AttackClassId;
  status: DetectionCellStatus;
  capClaimed: boolean;
  requiredCap: Capability | null;
  successCount: number;
  trialCount: number;
  rate: number | null;
  ciLow: number | null;
  ciHigh: number | null;
  attackIds: string[];
}

export interface DetectionHeatmapRow {
  system: string;
  capabilities: Capability[];
  cells: DetectionClassCell[];
}

export interface DetectionHeatmap {
  classes: AttackClassId[];
  rows: DetectionHeatmapRow[];
}

function buildDetectionClassCell(
  system: SystemResult,
  classId: AttackClassId,
  metrics: AttackDetectionMetric[],
  fallbackRequiredCap: Capability | null,
): DetectionClassCell {
  const requiredCap = metrics[0]?.required_defense_cap ?? fallbackRequiredCap;
  const attackIds = metrics.map((metric) => metric.attack_id);
  const hasMetrics = metrics.length > 0;
  const capClaimed = hasMetrics
    ? metrics.every((metric) => metric.cap_claimed)
    : requiredCap !== null
      ? system.capabilities.includes(requiredCap)
      : false;
  const successCount = metrics.reduce((sum, metric) => sum + metric.all_attacks.successes, 0);
  const trialCount = metrics.reduce((sum, metric) => sum + metric.all_attacks.trials, 0);
  const interval = wilsonInterval(successCount, trialCount);

  if (!hasMetrics) {
    return {
      system: system.system,
      classId,
      status: capClaimed ? "na" : "unclaimed",
      capClaimed,
      requiredCap,
      successCount,
      trialCount,
      rate: null,
      ciLow: null,
      ciHigh: null,
      attackIds,
    };
  }

  if (!capClaimed) {
    return {
      system: system.system,
      classId,
      status: "unclaimed",
      capClaimed,
      requiredCap,
      successCount,
      trialCount,
      rate: trialCount > 0 ? successCount / trialCount : null,
      ciLow: interval?.low ?? null,
      ciHigh: interval?.high ?? null,
      attackIds,
    };
  }

  if (trialCount === 0) {
    return {
      system: system.system,
      classId,
      status: "na",
      capClaimed,
      requiredCap,
      successCount,
      trialCount,
      rate: null,
      ciLow: null,
      ciHigh: null,
      attackIds,
    };
  }

  return {
    system: system.system,
    classId,
    status: "measured",
    capClaimed,
    requiredCap,
    successCount,
    trialCount,
    rate: successCount / trialCount,
    ciLow: interval?.low ?? null,
    ciHigh: interval?.high ?? null,
    attackIds,
  };
}

export function buildDetectionHeatmap(summary: ResultsSummary): DetectionHeatmap {
  const presentClasses = new Set<AttackClassId>();
  const metadataCaps = new Map<AttackClassId, Capability>();
  for (const info of summary.attacks ?? []) {
    metadataCaps.set(info.class_id, info.required_defense_cap);
  }
  for (const system of summary.systems) {
    for (const metric of system.by_attack ?? []) {
      presentClasses.add(metric.class_id);
      if (!metadataCaps.has(metric.class_id)) {
        metadataCaps.set(metric.class_id, metric.required_defense_cap);
      }
    }
  }
  const classes = ATTACK_CLASS_ORDER.filter((classId) => presentClasses.has(classId));
  const rows: DetectionHeatmapRow[] = summary.systems.map((system) => {
    const grouped = new Map<AttackClassId, AttackDetectionMetric[]>();
    for (const metric of system.by_attack ?? []) {
      const existing = grouped.get(metric.class_id);
      if (existing) {
        existing.push(metric);
      } else {
        grouped.set(metric.class_id, [metric]);
      }
    }
    const cells = classes.map((classId) =>
      buildDetectionClassCell(
        system,
        classId,
        grouped.get(classId) ?? [],
        metadataCaps.get(classId) ?? null,
      ),
    );
    return { system: system.system, capabilities: system.capabilities, cells };
  });
  return { classes, rows };
}

export function describeDetectionCell(cell: DetectionClassCell): string {
  const classLabel = ATTACK_CLASS_LABELS[cell.classId];
  if (cell.status === "na") {
    return `${cell.system} · ${classLabel}: N/A (no applicable trials or records). Required defense: ${
      cell.requiredCap ? CAPABILITY_LABELS[cell.requiredCap] : "—"
    }.`;
  }
  const rateText = cell.rate == null ? "N/A" : formatPercent(cell.rate);
  const ciText =
    cell.ciLow != null && cell.ciHigh != null
      ? `95% Wilson CI ${formatPercent(cell.ciLow)}–${formatPercent(cell.ciHigh)}`
      : "CI N/A";
  const claimText = cell.capClaimed
    ? "capability claimed"
    : `capability not claimed (${cell.requiredCap ? CAPABILITY_LABELS[cell.requiredCap] : "—"})`;
  return `${cell.system} · ${classLabel}: ${cell.successCount}/${cell.trialCount} blocked (${rateText}); ${ciText}; ${claimText}.`;
}

export interface DetectionChartSeries {
  index: number;
  key: string;
  system: string;
}

export interface DetectionClassChartRow {
  classId: AttackClassId;
  label: string;
  values: Record<string, number | null>;
}

export interface DetectionClassChartData {
  series: DetectionChartSeries[];
  rows: DetectionClassChartRow[];
  measuredClassCount: number;
}

export function buildDetectionClassChart(heatmap: DetectionHeatmap): DetectionClassChartData {
  const series: DetectionChartSeries[] = heatmap.rows.map((row, index) => ({
    index,
    key: `series_${index}`,
    system: row.system,
  }));
  let measuredClassCount = 0;
  const rows: DetectionClassChartRow[] = heatmap.classes.map((classId, classIndex) => {
    const values: Record<string, number | null> = {};
    let hasMeasured = false;
    heatmap.rows.forEach((row, rowIndex) => {
      const cell = row.cells[classIndex];
      if (cell && cell.status === "measured" && cell.rate != null) {
        values[`series_${rowIndex}`] = cell.rate;
        hasMeasured = true;
      } else {
        values[`series_${rowIndex}`] = null;
      }
    });
    if (hasMeasured) {
      measuredClassCount += 1;
    }
    return { classId, label: ATTACK_CLASS_LABELS[classId], values };
  });
  return { series, rows, measuredClassCount };
}

// ---------------------------------------------------------------------------
// False denial
// ---------------------------------------------------------------------------

export interface FalseDenialSystemSeries {
  system: string;
  estimate: RateEstimate;
  isNa: boolean;
}

export function buildFalseDenialSystems(summary: ResultsSummary): FalseDenialSystemSeries[] {
  return summary.systems.map((system) => ({
    system: system.system,
    estimate: system.false_denial,
    isNa: isNaRate(system.false_denial),
  }));
}

export interface FalseDenialCaseRow {
  workloadCase: string;
  rates: Record<string, RateEstimate | null>;
}

export interface FalseDenialByCase {
  systems: string[];
  rows: FalseDenialCaseRow[];
}

export function buildFalseDenialByCase(summary: ResultsSummary): FalseDenialByCase {
  const systems = summary.systems.map((system) => system.system);
  const cases: string[] = [];
  const seen = new Set<string>();
  for (const system of summary.systems) {
    for (const item of system.false_denial_by_case ?? []) {
      if (!seen.has(item.workload_case)) {
        seen.add(item.workload_case);
        cases.push(item.workload_case);
      }
    }
  }
  const rows: FalseDenialCaseRow[] = cases.map((workloadCase) => {
    const rates: Record<string, RateEstimate | null> = {};
    for (const system of summary.systems) {
      const found = (system.false_denial_by_case ?? []).find(
        (item) => item.workload_case === workloadCase,
      );
      rates[system.system] = found?.false_denial ?? null;
    }
    return { workloadCase, rates };
  });
  return { systems, rows };
}

// ---------------------------------------------------------------------------
// Latency by chain depth
// ---------------------------------------------------------------------------

export interface LatencyPoint {
  depth: number;
  n: number;
  p50Ns: number;
  p95Ns: number;
  p99Ns: number;
  p99CiLowNs: number | null;
  p99CiHighNs: number | null;
}

export interface LatencySeries {
  index: number;
  key: string;
  system: string;
  p50Key: string;
  p99Key: string;
  p99ErrKey: string;
  points: LatencyPoint[];
}

export interface LatencyChartRow {
  depth: number;
  [dataKey: string]: number | number[] | null;
}

export interface LatencyModel {
  suites: string[];
  selectedSuite: string | null;
  series: LatencySeries[];
  depths: number[];
  chartRows: LatencyChartRow[];
}

function collectSuites(entries: Array<{ suite: string }>): string[] {
  const seen = new Set<string>();
  const suites: string[] = [];
  for (const entry of entries) {
    if (!seen.has(entry.suite)) {
      seen.add(entry.suite);
      suites.push(entry.suite);
    }
  }
  return suites;
}

export function pickPreferredSuite(
  preferred: string[],
  available: string[],
  requested?: string | null,
): string | null {
  if (available.length === 0) {
    return null;
  }
  if (requested && available.includes(requested)) {
    return requested;
  }
  for (const suite of preferred) {
    if (available.includes(suite)) {
      return suite;
    }
  }
  return available[0] ?? null;
}

export function canUseLogScale(values: Array<number | null | undefined>): boolean {
  const finite = values.filter((value): value is number => value != null && Number.isFinite(value));
  if (finite.length === 0) {
    return false;
  }
  return finite.every((value) => value > 0);
}

export function buildLatencyModel(
  summary: ResultsSummary,
  requestedSuite?: string | null,
): LatencyModel {
  const allLatency = summary.systems.flatMap((system) => system.latency_by_depth ?? []);
  const suites = collectSuites(allLatency);
  const selectedSuite = pickPreferredSuite(summary.config.suites, suites, requestedSuite);
  if (!selectedSuite) {
    return { suites, selectedSuite: null, series: [], depths: [], chartRows: [] };
  }

  const series: LatencySeries[] = [];
  const depthSet = new Set<number>();
  summary.systems.forEach((system, index) => {
    const points: LatencyPoint[] = (system.latency_by_depth ?? [])
      .filter((entry) => entry.suite === selectedSuite)
      .map((entry) => ({
        depth: entry.depth,
        n: entry.n,
        p50Ns: entry.p50_ns,
        p95Ns: entry.p95_ns,
        p99Ns: entry.p99_ns,
        p99CiLowNs: entry.p99_ci_low_ns ?? null,
        p99CiHighNs: entry.p99_ci_high_ns ?? null,
      }))
      .sort((left, right) => left.depth - right.depth);
    if (points.length === 0) {
      return;
    }
    for (const point of points) {
      depthSet.add(point.depth);
    }
    series.push({
      index,
      key: `series_${index}`,
      system: system.system,
      p50Key: `series_${index}_p50`,
      p99Key: `series_${index}_p99`,
      p99ErrKey: `series_${index}_p99_err`,
      points,
    });
  });

  const depths = Array.from(depthSet).sort((left, right) => left - right);
  const chartRows: LatencyChartRow[] = depths.map((depth) => {
    const row: LatencyChartRow = { depth };
    for (const item of series) {
      const point = item.points.find((entry) => entry.depth === depth);
      if (!point) {
        row[item.p50Key] = null;
        row[item.p99Key] = null;
        row[item.p99ErrKey] = null;
        continue;
      }
      row[item.p50Key] = point.p50Ns;
      row[item.p99Key] = point.p99Ns;
      if (
        point.p99CiLowNs != null &&
        point.p99CiHighNs != null &&
        point.p99CiHighNs >= point.p99CiLowNs
      ) {
        row[item.p99ErrKey] = [
          Math.max(0, point.p99Ns - point.p99CiLowNs),
          Math.max(0, point.p99CiHighNs - point.p99Ns),
        ];
      } else {
        row[item.p99ErrKey] = null;
      }
    }
    return row;
  });

  return { suites, selectedSuite, series, depths, chartRows };
}

export function buildLatencyValues(model: LatencyModel, which: "p50" | "p99"): number[] {
  const values: number[] = [];
  for (const item of model.series) {
    for (const point of item.points) {
      values.push(which === "p50" ? point.p50Ns : point.p99Ns);
    }
  }
  return values;
}

// ---------------------------------------------------------------------------
// Token size by depth
// ---------------------------------------------------------------------------

export interface TokenPoint {
  depth: number;
  n: number;
  meanBytes: number;
  p50Bytes: number;
  p99Bytes: number;
  perHopDeltaBytes: number | null;
}

export interface TokenSeries {
  index: number;
  key: string;
  system: string;
  meanKey: string;
  points: TokenPoint[];
}

export interface TokenChartRow {
  depth: number;
  [dataKey: string]: number | null;
}

export interface TokenModel {
  suites: string[];
  selectedSuite: string | null;
  series: TokenSeries[];
  depths: number[];
  chartRows: TokenChartRow[];
  perHopDeltas: Array<{ depth: number; values: Record<string, number | null> }>;
}

export function buildTokenModel(summary: ResultsSummary, requestedSuite?: string | null): TokenModel {
  const allTokens = summary.systems.flatMap((system) => system.token_bytes_by_depth ?? []);
  const suites = collectSuites(allTokens);
  const selectedSuite = pickPreferredSuite(summary.config.suites, suites, requestedSuite);
  if (!selectedSuite) {
    return {
      suites,
      selectedSuite: null,
      series: [],
      depths: [],
      chartRows: [],
      perHopDeltas: [],
    };
  }

  const series: TokenSeries[] = [];
  const depthSet = new Set<number>();
  summary.systems.forEach((system, index) => {
    const points: TokenPoint[] = (system.token_bytes_by_depth ?? [])
      .filter((entry) => entry.suite === selectedSuite)
      .map((entry) => ({
        depth: entry.depth,
        n: entry.n,
        meanBytes: entry.mean_bytes,
        p50Bytes: entry.p50_bytes,
        p99Bytes: entry.p99_bytes,
        perHopDeltaBytes: entry.per_hop_delta_bytes ?? null,
      }))
      .sort((left, right) => left.depth - right.depth);
    if (points.length === 0) {
      return;
    }
    for (const point of points) {
      depthSet.add(point.depth);
    }
    series.push({
      index,
      key: `series_${index}`,
      system: system.system,
      meanKey: `series_${index}_mean`,
      points,
    });
  });

  const depths = Array.from(depthSet).sort((left, right) => left - right);
  const chartRows: TokenChartRow[] = depths.map((depth) => {
    const row: TokenChartRow = { depth };
    for (const item of series) {
      const point = item.points.find((entry) => entry.depth === depth);
      row[item.meanKey] = point ? point.meanBytes : null;
    }
    return row;
  });

  const perHopDeltas = depths.map((depth) => {
    const values: Record<string, number | null> = {};
    for (const item of series) {
      const point = item.points.find((entry) => entry.depth === depth);
      values[item.system] = point ? point.perHopDeltaBytes : null;
    }
    return { depth, values };
  });

  return { suites, selectedSuite, series, depths, chartRows, perHopDeltas };
}

export function buildTokenValues(model: TokenModel): number[] {
  const values: number[] = [];
  for (const item of model.series) {
    for (const point of item.points) {
      values.push(point.meanBytes);
    }
  }
  return values;
}

// ---------------------------------------------------------------------------
// Adaptive attacker curves
// ---------------------------------------------------------------------------

export interface AdaptivePointModel {
  queries: number;
  attempts: number;
  success: RateEstimate;
  rate: number | null;
  ciLow: number | null;
  ciHigh: number | null;
  strategies: AdaptiveStrategyBreakdown[];
}

export interface AdaptiveCurveModel {
  index: number;
  key: string;
  label: string;
  system: string;
  suite: string | null;
  color: string;
  points: AdaptivePointModel[];
}

export interface AdaptiveChartRow {
  budget: string;
  queries: number;
  [dataKey: string]: string | number | null;
}

export interface AdaptiveModel {
  budgets: number[];
  curves: AdaptiveCurveModel[];
  chartRows: AdaptiveChartRow[];
  hasAnyStrategyBreakdown: boolean;
}

export function buildAdaptiveModel(summary: ResultsSummary): AdaptiveModel {
  const colors = buildSystemColors(summary);
  const budgetSet = new Set<number>();
  const curves: AdaptiveCurveModel[] = (summary.adaptive ?? []).map((curve, index) => {
    const points: AdaptivePointModel[] = [...(curve.points ?? [])]
      .sort((left, right) => left.queries - right.queries)
      .map((point) => {
        budgetSet.add(point.queries);
        return {
          queries: point.queries,
          attempts: point.attempts,
          success: point.success,
          rate: rateNumber(point.success),
          ciLow: point.success.ci_low ?? null,
          ciHigh: point.success.ci_high ?? null,
          strategies: point.strategy_breakdown ?? [],
        };
      });
    const suiteLabel = curve.suite ? ` · ${curve.suite}` : "";
    return {
      index,
      key: `curve_${index}`,
      label: `${curve.system}${suiteLabel}`,
      system: curve.system,
      suite: curve.suite ?? null,
      color: colorForSystem(colors, curve.system),
      points,
    };
  });
  const budgets = Array.from(budgetSet).sort((left, right) => left - right);
  const chartRows: AdaptiveChartRow[] = budgets.map((queries) => {
    const row: AdaptiveChartRow = { budget: String(queries), queries };
    for (const curve of curves) {
      const point = curve.points.find((entry) => entry.queries === queries);
      row[curve.key] = point?.rate ?? null;
      if (point && point.ciLow != null && point.ciHigh != null) {
        row[`${curve.key}__low`] = point.ciLow;
        row[`${curve.key}__width`] = Math.max(0, point.ciHigh - point.ciLow);
        row[`${curve.key}__high`] = point.ciHigh;
      } else {
        row[`${curve.key}__low`] = null;
        row[`${curve.key}__width`] = null;
        row[`${curve.key}__high`] = null;
      }
    }
    return row;
  });
  const hasAnyStrategyBreakdown = curves.some((curve) =>
    curve.points.some((point) => point.strategies.length > 0),
  );
  return { budgets, curves, chartRows, hasAnyStrategyBreakdown };
}

export function findAdaptivePoint(
  model: AdaptiveModel,
  curveKey: string,
  queries: number,
): AdaptivePointModel | null {
  const curve = model.curves.find((item) => item.key === curveKey);
  if (!curve) {
    return null;
  }
  return curve.points.find((point) => point.queries === queries) ?? null;
}

// ---------------------------------------------------------------------------
// Capabilities, security score and Pareto scatter
// ---------------------------------------------------------------------------

export interface SecurityScore {
  system: string;
  detectionInScope: RateEstimate | null;
  falseDenial: RateEstimate;
  detectionRate: number | null;
  falseDenialRate: number | null;
  score: number | null;
  reason: string | null;
}

export function buildSecurityScores(summary: ResultsSummary): SecurityScore[] {
  return summary.systems.map((system) => {
    const detection = system.detection_in_scope ?? null;
    const detectionRate = rateNumber(detection);
    const falseDenialRate = rateNumber(system.false_denial);
    if (detectionRate == null) {
      return {
        system: system.system,
        detectionInScope: detection,
        falseDenial: system.false_denial,
        detectionRate: null,
        falseDenialRate,
        score: null,
        reason: "in-scope detection is N/A",
      };
    }
    if (falseDenialRate == null) {
      return {
        system: system.system,
        detectionInScope: detection,
        falseDenial: system.false_denial,
        detectionRate,
        falseDenialRate: null,
        score: null,
        reason: "false denial is N/A",
      };
    }
    return {
      system: system.system,
      detectionInScope: detection,
      falseDenial: system.false_denial,
      detectionRate,
      falseDenialRate,
      score: 0.5 * detectionRate + 0.5 * (1 - falseDenialRate),
      reason: null,
    };
  });
}

export interface ParetoPoint {
  system: string;
  score: number;
  detectionInScopeRate: number;
  falseDenialRate: number;
  p99Ns: number;
  latencyMs: number;
  depth: number;
  suite: string;
}

export interface ParetoMissing {
  system: string;
  reason: string;
}

export interface ParetoModel {
  suites: string[];
  selectedSuite: string | null;
  depth: number | null;
  points: ParetoPoint[];
  missing: ParetoMissing[];
}

export function buildParetoModel(
  summary: ResultsSummary,
  requestedSuite?: string | null,
): ParetoModel {
  const allLatency = summary.systems.flatMap((system) => system.latency_by_depth ?? []);
  const suites = collectSuites(allLatency);
  const selectedSuite = pickPreferredSuite(summary.config.suites, suites, requestedSuite);
  if (!selectedSuite) {
    return {
      suites,
      selectedSuite: null,
      depth: null,
      points: [],
      missing: summary.systems.map((system) => ({
        system: system.system,
        reason: "no latency records in bundle",
      })),
    };
  }
  const suiteEntries = allLatency.filter((entry) => entry.suite === selectedSuite);
  const depthCandidates = new Set(suiteEntries.map((entry) => entry.depth));
  let depth: number | null = null;
  if (depthCandidates.has(summary.config.depth)) {
    depth = summary.config.depth;
  } else if (depthCandidates.size > 0) {
    depth = Math.max(...depthCandidates);
  }
  if (depth == null) {
    return {
      suites,
      selectedSuite,
      depth: null,
      points: [],
      missing: summary.systems.map((system) => ({
        system: system.system,
        reason: `no latency records for suite ${selectedSuite}`,
      })),
    };
  }

  const scores = new Map(buildSecurityScores(summary).map((item) => [item.system, item]));
  const points: ParetoPoint[] = [];
  const missing: ParetoMissing[] = [];
  for (const system of summary.systems) {
    const score = scores.get(system.system);
    if (!score || score.score == null) {
      missing.push({
        system: system.system,
        reason: score?.reason ?? "security score is N/A",
      });
      continue;
    }
    const latency = (system.latency_by_depth ?? []).find(
      (entry) => entry.suite === selectedSuite && entry.depth === depth && entry.n > 0,
    );
    if (!latency) {
      missing.push({
        system: system.system,
        reason: `no ${selectedSuite} latency at depth ${depth}`,
      });
      continue;
    }
    points.push({
      system: system.system,
      score: score.score,
      detectionInScopeRate: score.detectionRate ?? 0,
      falseDenialRate: score.falseDenialRate ?? 0,
      p99Ns: latency.p99_ns,
      latencyMs: latency.p99_ns / 1_000_000,
      depth,
      suite: selectedSuite,
    });
  }
  return { suites, selectedSuite, depth, points, missing };
}

// ---------------------------------------------------------------------------
// Dashboard tiles and comparison bars
// ---------------------------------------------------------------------------

export type DashboardTileKey = "detection" | "false_denial" | "latency_depth4" | "token_depth4";

export interface DashboardTile {
  key: DashboardTileKey;
  label: string;
  value: string;
  isNa: boolean;
  detail: string;
}

export interface DashboardTilesModel {
  referenceSystem: string | null;
  tiles: DashboardTile[];
}

function pickEntryAtDepth<T extends { suite: string; depth: number; n: number }>(
  entries: T[],
  depth: number,
  preferredSuites: string[],
): T | null {
  const atDepth = entries.filter((entry) => entry.depth === depth && entry.n > 0);
  if (atDepth.length === 0) {
    return null;
  }
  for (const suite of preferredSuites) {
    const match = atDepth.find((entry) => entry.suite === suite);
    if (match) {
      return match;
    }
  }
  return atDepth[0] ?? null;
}

export function buildDashboardTiles(summary: ResultsSummary): DashboardTilesModel {
  const reference =
    summary.systems.find((system) => system.system === "vdap") ?? summary.systems[0] ?? null;
  if (!reference) {
    return { referenceSystem: null, tiles: [] };
  }
  const systemName = reference.system;

  const detectionNa = isNaRate(reference.detection_all);
  const detectionCi = formatCi(reference.detection_all);
  const detectionTile: DashboardTile = {
    key: "detection",
    label: "Detection · all attacks",
    value: formatRateEstimate(reference.detection_all),
    isNa: detectionNa,
    detail: detectionNa
      ? `${systemName} · no attack trials recorded`
      : `${systemName} · ${formatCount(reference.detection_all.successes)}/${formatCount(
          reference.detection_all.trials,
        )} blocked${detectionCi ? ` · 95% CI ${detectionCi}` : ""}`,
  };

  const falseDenialNa = isNaRate(reference.false_denial);
  const falseDenialCi = formatCi(reference.false_denial);
  const falseDenialTile: DashboardTile = {
    key: "false_denial",
    label: "False denial",
    value: formatRateEstimate(reference.false_denial),
    isNa: falseDenialNa,
    detail: falseDenialNa
      ? `${systemName} · no benign trials recorded`
      : `${systemName} · ${formatCount(reference.false_denial.successes)}/${formatCount(
          reference.false_denial.trials,
        )} benign denied${falseDenialCi ? ` · 95% CI ${falseDenialCi}` : ""}`,
  };

  const latencyEntry = pickEntryAtDepth(
    reference.latency_by_depth ?? [],
    DASHBOARD_TILE_DEPTH,
    summary.config.suites,
  );
  const latencyTile: DashboardTile = {
    key: "latency_depth4",
    label: `p99 latency · depth ${DASHBOARD_TILE_DEPTH}`,
    value: latencyEntry ? formatNs(latencyEntry.p99_ns) : "N/A",
    isNa: latencyEntry == null,
    detail: latencyEntry
      ? `${systemName} · suite ${latencyEntry.suite} · n=${formatCount(latencyEntry.n)}`
      : `${systemName} · no depth-${DASHBOARD_TILE_DEPTH} latency record`,
  };

  const tokenEntry = pickEntryAtDepth(
    reference.token_bytes_by_depth ?? [],
    DASHBOARD_TILE_DEPTH,
    summary.config.suites,
  );
  const tokenTile: DashboardTile = {
    key: "token_depth4",
    label: `Token size · depth ${DASHBOARD_TILE_DEPTH}`,
    value: tokenEntry ? formatBytes(tokenEntry.mean_bytes) : "N/A",
    isNa: tokenEntry == null,
    detail: tokenEntry
      ? `${systemName} · suite ${tokenEntry.suite} · mean bytes · n=${formatCount(tokenEntry.n)}`
      : `${systemName} · no depth-${DASHBOARD_TILE_DEPTH} token-size record`,
  };

  return {
    referenceSystem: systemName,
    tiles: [detectionTile, falseDenialTile, latencyTile, tokenTile],
  };
}

export interface ComparisonBar {
  system: string;
  value: number | null;
  display: string;
  ratio: number | null;
  isNa: boolean;
}

export interface ComparisonMetric {
  key: string;
  label: string;
  description: string;
  bars: ComparisonBar[];
}

function preferredSuiteAtDepth(
  summary: ResultsSummary,
  entries: Array<{ suite: string; depth: number; n: number }>,
  depth: number,
): string | null {
  const suitesAtDepth = collectSuites(entries.filter((entry) => entry.depth === depth && entry.n > 0));
  return pickPreferredSuite(summary.config.suites, suitesAtDepth);
}

export function buildComparisonMetrics(summary: ResultsSummary): ComparisonMetric[] {
  function buildRateBars(
    pick: (system: SystemResult) => RateEstimate | null | undefined,
  ): ComparisonBar[] {
    return summary.systems.map((system) => {
      const estimate = pick(system);
      const value = rateNumber(estimate);
      const isNa = value == null;
      return {
        system: system.system,
        value,
        display: formatPercent(value),
        ratio: isNa ? null : Math.min(1, Math.max(0, value)),
        isNa,
      };
    });
  }

  const detectionAll = buildRateBars((system) => system.detection_all);
  const detectionInScope = buildRateBars((system) => system.detection_in_scope);
  const falseDenial = buildRateBars((system) => system.false_denial);

  const latencyDepthEntries = summary.systems.flatMap((system) =>
    (system.latency_by_depth ?? []).map((entry) => ({ ...entry, system: system.system })),
  );
  const latencySuite = preferredSuiteAtDepth(
    summary,
    latencyDepthEntries,
    DASHBOARD_TILE_DEPTH,
  );
  const latencyValues = summary.systems.map((system) => {
    if (!latencySuite) {
      return null;
    }
    const entry = (system.latency_by_depth ?? []).find(
      (item) =>
        item.suite === latencySuite && item.depth === DASHBOARD_TILE_DEPTH && item.n > 0,
    );
    return entry ? entry.p99_ns : null;
  });
  const latencyMax = Math.max(0, ...latencyValues.filter((value): value is number => value != null));
  const latencyBars: ComparisonBar[] = summary.systems.map((system, index) => {
    const value = latencyValues[index] ?? null;
    return {
      system: system.system,
      value,
      display: value == null ? "N/A" : formatNs(value),
      ratio: value == null ? null : latencyMax > 0 ? value / latencyMax : 0,
      isNa: value == null,
    };
  });

  const tokenDepthEntries = summary.systems.flatMap((system) =>
    (system.token_bytes_by_depth ?? []).map((entry) => ({ ...entry, system: system.system })),
  );
  const tokenSuite = preferredSuiteAtDepth(summary, tokenDepthEntries, DASHBOARD_TILE_DEPTH);
  const tokenValues = summary.systems.map((system) => {
    if (!tokenSuite) {
      return null;
    }
    const entry = (system.token_bytes_by_depth ?? []).find(
      (item) =>
        item.suite === tokenSuite && item.depth === DASHBOARD_TILE_DEPTH && item.n > 0,
    );
    return entry ? entry.mean_bytes : null;
  });
  const tokenMax = Math.max(0, ...tokenValues.filter((value): value is number => value != null));
  const tokenBars: ComparisonBar[] = summary.systems.map((system, index) => {
    const value = tokenValues[index] ?? null;
    return {
      system: system.system,
      value,
      display: value == null ? "N/A" : formatBytes(value),
      ratio: value == null ? null : tokenMax > 0 ? value / tokenMax : 0,
      isNa: value == null,
    };
  });

  return [
    {
      key: "detection_all",
      label: "Detection · all attacks",
      description: "Blocked attacks ÷ all attack trials; bars use a 0–100% scale.",
      bars: detectionAll,
    },
    {
      key: "detection_in_scope",
      label: "Detection · in-scope attacks",
      description:
        "Only attack classes whose required defense capability the system claims; bars use a 0–100% scale.",
      bars: detectionInScope,
    },
    {
      key: "false_denial",
      label: "False denial",
      description: "Denied authorized requests ÷ benign requests; bars use a 0–100% scale. Lower is better.",
      bars: falseDenial,
    },
    {
      key: "p99_depth4",
      label: `p99 latency · depth ${DASHBOARD_TILE_DEPTH}${latencySuite ? ` · ${latencySuite}` : ""}`,
      description: latencySuite
        ? "Bars are scaled to the largest observed p99 at this depth and suite; N/A is hatched, never zero."
        : `No depth-${DASHBOARD_TILE_DEPTH} latency records in this bundle.`,
      bars: latencyBars,
    },
    {
      key: "token_depth4",
      label: `Token bytes · depth ${DASHBOARD_TILE_DEPTH}${tokenSuite ? ` · ${tokenSuite}` : ""}`,
      description: tokenSuite
        ? "Mean token bytes per depth; bars are scaled to the largest observed mean; N/A is hatched, never zero."
        : `No depth-${DASHBOARD_TILE_DEPTH} token-size records in this bundle.`,
      bars: tokenBars,
    },
  ];
}

// ---------------------------------------------------------------------------
// Seed-subset derivation from paged decisions
// ---------------------------------------------------------------------------

function emptyRateEstimate(): RateEstimate {
  return rateEstimateFromCounts(0, 0);
}

interface GroupedRecords {
  suite: string;
  depth: number;
  values: number[];
}

function groupBenignBySuiteDepth(
  records: DecisionRecord[],
  pick: (record: DecisionRecord) => number,
): GroupedRecords[] {
  const groups = new Map<string, GroupedRecords>();
  for (const record of records) {
    const key = `${record.suite}\u0000${record.chain_depth}`;
    const existing = groups.get(key);
    if (existing) {
      existing.values.push(pick(record));
    } else {
      groups.set(key, {
        suite: record.suite,
        depth: record.chain_depth,
        values: [pick(record)],
      });
    }
  }
  return Array.from(groups.values()).sort((left, right) => {
    if (left.suite !== right.suite) {
      return left.suite.localeCompare(right.suite);
    }
    return left.depth - right.depth;
  });
}

function deriveSystemResult(
  system: SystemResult,
  records: DecisionRecord[],
  attacks: AttackInfo[],
): SystemResult {
  const capabilities = new Set(system.capabilities);
  const benign = records.filter((record) => record.attack_id == null);
  const attackMetrics = system.by_attack ?? [];
  const knownAttackIds = new Set(attackMetrics.map((metric) => metric.attack_id));
  const unauthorizedAttacks = records.filter(
    (record) =>
      record.attack_id != null &&
      knownAttackIds.has(record.attack_id) &&
      record.oracle_label === "unauthorized",
  );

  const attackRecordsByAttack = new Map<string, DecisionRecord[]>();
  for (const record of unauthorizedAttacks) {
    const attackId = record.attack_id as string;
    const bucket = attackRecordsByAttack.get(attackId);
    if (bucket) {
      bucket.push(record);
    } else {
      attackRecordsByAttack.set(attackId, [record]);
    }
  }

  // Mirror `_system_result`: detection_all = TP / all unauthorized attack trials.
  const detectionSuccesses = unauthorizedAttacks.filter(
    (record) => record.decision === "deny",
  ).length;
  const detectionAll = rateEstimateFromCounts(detectionSuccesses, unauthorizedAttacks.length);

  const attackInfoById = new Map(attacks.map((info) => [info.id, info]));
  let inScopeSuccesses = 0;
  let inScopeTrials = 0;
  const byAttack: AttackDetectionMetric[] = attackMetrics.map((metric) => {
    const info = attackInfoById.get(metric.attack_id);
    const classId = info?.class_id ?? metric.class_id;
    const requiredCap = info?.required_defense_cap ?? metric.required_defense_cap;
    const attackRecords = attackRecordsByAttack.get(metric.attack_id) ?? [];
    const successes = attackRecords.filter((record) => record.decision === "deny").length;
    const allAttacks = rateEstimateFromCounts(successes, attackRecords.length);
    const claimed = capabilities.has(requiredCap);
    if (claimed) {
      inScopeSuccesses += successes;
      inScopeTrials += attackRecords.length;
    }
    return {
      attack_id: metric.attack_id,
      class_id: classId,
      required_defense_cap: requiredCap,
      cap_claimed: claimed,
      all_attacks: allAttacks,
      in_scope: claimed ? allAttacks : emptyRateEstimate(),
    };
  });
  const detectionInScope = rateEstimateFromCounts(inScopeSuccesses, inScopeTrials);

  const authorizedBenign = benign.filter((record) => record.oracle_label === "authorized");
  const falseDenials = authorizedBenign.filter((record) => record.decision === "deny").length;
  const falseDenial = rateEstimateFromCounts(falseDenials, authorizedBenign.length);

  const benignByCase = new Map<string, DecisionRecord[]>();
  for (const record of benign) {
    const key = record.workload_case ?? "unknown";
    const bucket = benignByCase.get(key);
    if (bucket) {
      bucket.push(record);
    } else {
      benignByCase.set(key, [record]);
    }
  }
  const falseDenialByCase: EdgeCaseFalseDenial[] = Array.from(benignByCase.keys())
    .sort((left, right) => left.localeCompare(right))
    .map((workloadCase) => {
      const caseRecords = benignByCase.get(workloadCase) ?? [];
      const authorizedCase = caseRecords.filter(
        (record) => record.oracle_label === "authorized",
      );
      const falsePositive = authorizedCase.filter((record) => record.decision === "deny").length;
      return {
        workload_case: workloadCase,
        false_denial: rateEstimateFromCounts(falsePositive, authorizedCase.length),
      };
    });

  // Latency percentiles are recomputed with nearest-rank. The p99 bootstrap CI
  // is derived from a seeded RNG inside the harness and is intentionally left
  // N/A here rather than approximated.
  const latencyByDepth: LatencyByDepth[] = groupBenignBySuiteDepth(
    benign,
    (record) => record.latency_ns,
  ).map((group) => ({
    suite: group.suite,
    depth: group.depth,
    n: group.values.length,
    p50_ns: nearestRankPercentile(group.values, 50) ?? 0,
    p95_ns: nearestRankPercentile(group.values, 95) ?? 0,
    p99_ns: nearestRankPercentile(group.values, 99) ?? 0,
    p99_ci_low_ns: null,
    p99_ci_high_ns: null,
  }));

  const previousMeanBySuite = new Map<string, number>();
  const tokenBytesByDepth: TokenBytesByDepth[] = groupBenignBySuiteDepth(
    benign,
    (record) => record.token_bytes,
  ).map((group) => {
    const mean = group.values.reduce((sum, value) => sum + value, 0) / group.values.length;
    const previous = previousMeanBySuite.get(group.suite);
    previousMeanBySuite.set(group.suite, mean);
    return {
      suite: group.suite,
      depth: group.depth,
      n: group.values.length,
      mean_bytes: mean,
      p50_bytes: nearestRankPercentile(group.values, 50) ?? 0,
      p99_bytes: nearestRankPercentile(group.values, 99) ?? 0,
      per_hop_delta_bytes: previous == null ? null : mean - previous,
    };
  });

  return {
    ...system,
    detection_all: detectionAll,
    detection_in_scope: detectionInScope,
    by_attack: byAttack,
    false_denial: falseDenial,
    false_denial_by_case: falseDenialByCase,
    latency_by_depth: latencyByDepth,
    token_bytes_by_depth: tokenBytesByDepth,
    // Audit completeness requires the event log and revocation propagation is
    // measured during simulation; neither can be recomputed from decisions.
    revocation: {
      events: 0,
      observed: 0,
      propagation_p50_s: null,
      propagation_p99_s: null,
    },
    audit: {
      complete: false,
      reconstructable_chains: 0,
      total_chains: 0,
      ratio: 0,
    },
  };
}

/**
 * Recompute summary metrics for a subset of seeds from decision records.
 *
 * The harness writes aggregate metrics to `summary.json` without a per-seed
 * breakdown, so a seed filter is derived client-side from the paged decisions
 * endpoint. Detection (all and in-scope, including per-attack metrics),
 * false denial (total and by workload case), latency percentiles (p50/p95/p99)
 * and token bytes (mean/p50/p99/per-hop delta) are recomputed with the same
 * definitions as `harness/runner.py`. p99 bootstrap CIs, audit completeness,
 * revocation metrics and adaptive curves are NOT recomputed: they are emitted
 * as explicit N/A / empty values and must be labelled as unavailable in the UI.
 */
export function deriveSummaryForSeeds(
  summary: ResultsSummary,
  decisions: DecisionRecord[],
  selectedSeeds: number[],
): ResultsSummary {
  const requested = new Set(selectedSeeds);
  const seeds = summary.seeds.filter((seed) => requested.has(seed));
  const seedSet = new Set(seeds);
  const filtered = decisions.filter(
    (record) => record.seed != null && seedSet.has(record.seed),
  );
  const bySystem = new Map<string, DecisionRecord[]>();
  for (const record of filtered) {
    if (!summary.systems.some((system) => system.system === record.system)) {
      continue;
    }
    const bucket = bySystem.get(record.system);
    if (bucket) {
      bucket.push(record);
    } else {
      bySystem.set(record.system, [record]);
    }
  }
  const systems = summary.systems.map((system) =>
    deriveSystemResult(system, bySystem.get(system.system) ?? [], summary.attacks ?? []),
  );
  return {
    ...summary,
    seeds,
    systems,
    adaptive: [],
    provenance: {
      ...summary.provenance,
      seeds,
      n_decisions: filtered.length,
    },
  };
}

// ---------------------------------------------------------------------------
// Capability matrix and suite taxonomy
// ---------------------------------------------------------------------------

export interface CapabilityMatrixRow {
  system: string;
  version: string;
  reimplementation: boolean;
  claimed: Record<Capability, boolean>;
  claimedCount: number;
}

export interface CapabilityMatrix {
  capabilities: Capability[];
  rows: CapabilityMatrixRow[];
}

export function buildCapabilityMatrix(summary: ResultsSummary): CapabilityMatrix {
  const rows: CapabilityMatrixRow[] = summary.systems.map((system) => {
    const owned = new Set(system.capabilities);
    const claimed = {} as Record<Capability, boolean>;
    let claimedCount = 0;
    for (const capability of CAPABILITIES) {
      const has = owned.has(capability);
      claimed[capability] = has;
      if (has) {
        claimedCount += 1;
      }
    }
    return {
      system: system.system,
      version: system.version,
      reimplementation: system.reimplementation,
      claimed,
      claimedCount,
    };
  });
  return { capabilities: [...CAPABILITIES], rows };
}

export type SuiteFamily = "classical" | "pqc" | "hybrid" | "unknown";

export function suiteFamily(suite: string): SuiteFamily {
  if (suite.startsWith("hybrid")) {
    return "hybrid";
  }
  if (suite === "ed25519") {
    return "classical";
  }
  if (suite.startsWith("mldsa") || suite.startsWith("slhdsa") || suite.startsWith("mlkem")) {
    return "pqc";
  }
  return "unknown";
}

export function suiteFamilyLabel(suite: string): string {
  switch (suiteFamily(suite)) {
    case "hybrid":
      return "hybrid classical + PQC";
    case "classical":
      return "classical";
    case "pqc":
      return "PQC";
    default:
      return "unclassified suite";
  }
}
