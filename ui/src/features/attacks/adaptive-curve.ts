import type { AdaptiveCurvePoint, RateEstimate, ResultsAdaptiveCurve } from "./types";

export interface AdaptiveStrategyRow {
  strategy: string;
  attempts: number;
  trials: number;
  successes: number;
  rate: number | null;
  ratePct: number | null;
}

export interface AdaptiveCurveRow {
  queries: number;
  attempts: number;
  trials: number;
  successes: number;
  rate: number | null;
  ratePct: number | null;
  ciLow: number | null;
  ciHigh: number | null;
  ciLowPct: number | null;
  ciHighPct: number | null;
  /** [ciLowPct, ciHighPct] for a Recharts range area, or null when no CI is reported. */
  ciBand: [number, number] | null;
  ciMethod: string | null;
  strategies: AdaptiveStrategyRow[];
}

export interface DerivedAdaptiveCurve {
  curve: ResultsAdaptiveCurve;
  rows: AdaptiveCurveRow[];
}

function finiteOrNull(value: number | null | undefined): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function pctOrNull(rate: number | null): number | null {
  return rate === null ? null : rate * 100;
}

function strategyRow(
  strategy: string,
  attempts: number,
  success: RateEstimate,
): AdaptiveStrategyRow {
  const rate = finiteOrNull(success.rate);
  return {
    strategy,
    attempts,
    trials: success.trials,
    successes: success.successes,
    rate,
    ratePct: pctOrNull(rate),
  };
}

function curveRow(point: AdaptiveCurvePoint): AdaptiveCurveRow {
  const success = point.success;
  const rate = finiteOrNull(success.rate);
  const ciLow = finiteOrNull(success.ci_low);
  const ciHigh = finiteOrNull(success.ci_high);
  const ciLowPct = ciLow === null ? null : ciLow * 100;
  const ciHighPct = ciHigh === null ? null : ciHigh * 100;
  const hasBand =
    ciLowPct !== null && ciHighPct !== null && ciLowPct <= ciHighPct && rate !== null;
  return {
    queries: point.queries,
    attempts: point.attempts,
    trials: success.trials,
    successes: success.successes,
    rate,
    ratePct: pctOrNull(rate),
    ciLow,
    ciHigh,
    ciLowPct,
    ciHighPct,
    ciBand: hasBand ? [ciLowPct, ciHighPct] : null,
    ciMethod: success.ci_method ?? null,
    strategies: (point.strategy_breakdown ?? []).map((item) =>
      strategyRow(item.strategy, item.attempts, item.success),
    ),
  };
}

export function deriveAdaptiveCurve(
  summary: {
    adaptive?: ResultsAdaptiveCurve[] | null;
  },
  system: string,
  suite?: string | null,
): DerivedAdaptiveCurve | null {
  const curves = summary.adaptive ?? [];
  const matching = curves.filter((curve) => curve.system === system);
  if (matching.length === 0) {
    return null;
  }
  const curve =
    (suite ? matching.find((candidate) => candidate.suite === suite) : undefined) ??
    matching[0];
  const points = curve.points ?? [];
  const rows = [...points]
    .sort((left, right) => left.queries - right.queries)
    .map(curveRow);
  return { curve, rows };
}
