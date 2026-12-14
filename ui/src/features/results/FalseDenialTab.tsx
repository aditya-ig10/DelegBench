import { useId, useMemo } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ErrorBar,
  XAxis,
  YAxis,
} from "recharts";

import type { ResultsSummary } from "@/api/client";
import {
  ChartContainer,
  ChartTooltip,
  type ChartConfig,
} from "@/components/ui/chart";
import { NaCell, SystemSwatch } from "@/features/results/ResultsBits";
import { ResultsChartFrame } from "@/features/results/ResultsChartFrame";
import {
  DEFAULT_RESULTS_VIEW_META,
  buildFalseDenialByCase,
  buildSystemColors,
  ciErrorPair,
  colorForSystem,
  formatCi,
  formatCount,
  formatPercent,
  isNaRate,
  rateNumber,
  type FalseDenialByCase,
  type ResultsViewMeta,
} from "@/features/results/model";
import { useReducedMotion } from "@/features/results/useReducedMotion";

interface SystemBarRow {
  system: string;
  rate: number | null;
  rate_err?: [number, number];
  naBar: number | null;
  isNa: boolean;
  display: string;
  ci: string | null;
  successes: number | null;
  trials: number | null;
  naReason: string;
}

interface SystemTooltipProps {
  active?: boolean;
  payload?: Array<{ payload?: SystemBarRow }>;
}

function SystemDenialTooltip({ active, payload }: SystemTooltipProps) {
  const row = payload?.[0]?.payload;
  if (!active || !row) {
    return null;
  }
  return (
    <div className="min-w-48 rounded-md border border-border bg-popover px-3 py-2 text-xs text-popover-foreground shadow-md">
      <p className="mb-1 font-mono font-medium text-foreground">{row.system}</p>
      {row.isNa ? (
        <p className="flex items-center gap-1.5 text-muted-foreground">
          <NaCell /> {row.naReason}
        </p>
      ) : (
        <>
          <p className="font-mono tabular-nums text-foreground">
            {row.display}
            {row.ci ? ` · 95% CI ${row.ci}` : ""}
          </p>
          <p className="mt-0.5 font-mono text-[10px] tabular-nums text-muted-foreground">
            {formatCount(row.successes)}/{formatCount(row.trials)} benign denied
          </p>
        </>
      )}
    </div>
  );
}

interface CaseChartRow {
  workload_case: string;
  [key: string]: string | number | null | [number, number];
}

interface CaseTooltipProps {
  active?: boolean;
  payload?: Array<{ payload?: CaseChartRow }>;
}

function CaseDenialTooltip({
  active,
  payload,
  systems,
  byCase,
}: CaseTooltipProps & { systems: string[]; byCase: FalseDenialByCase }) {
  const row = payload?.[0]?.payload;
  if (!active || !row) {
    return null;
  }
  const sourceRow = byCase.rows.find((item) => item.workloadCase === row.workload_case);
  return (
    <div className="min-w-56 rounded-md border border-border bg-popover px-3 py-2 text-xs text-popover-foreground shadow-md">
      <p className="mb-1.5 font-mono font-medium text-foreground">{row.workload_case}</p>
      <div className="space-y-1">
        {systems.map((system, index) => {
          const estimate = sourceRow?.rates[system] ?? null;
          const value = row[`s_${index}`];
          return (
            <div key={system} className="flex items-start justify-between gap-3">
              <span className="font-mono text-muted-foreground">{system}</span>
              {typeof value !== "number" || !estimate || isNaRate(estimate) ? (
                <NaCell title="No benign trials recorded for this workload case" />
              ) : (
                <span className="text-right font-mono tabular-nums text-foreground">
                  {formatPercent(value)}
                  {estimate.ci_low != null && estimate.ci_high != null ? (
                    <span className="block text-[10px] text-muted-foreground">
                      CI {formatPercent(estimate.ci_low)}–{formatPercent(estimate.ci_high)}
                    </span>
                  ) : null}
                </span>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}

export function FalseDenialTab({
  summary,
  meta = DEFAULT_RESULTS_VIEW_META,
}: {
  summary: ResultsSummary;
  meta?: ResultsViewMeta;
}) {
  const reducedMotion = useReducedMotion();
  const hatchId = `na-hatch-${useId().replace(/[^a-zA-Z0-9_-]/g, "")}`;
  const colors = useMemo(() => buildSystemColors(summary), [summary]);

  const systemRows = useMemo<SystemBarRow[]>(
    () =>
      summary.systems.map((system) => {
        const estimate = system.false_denial;
        const isNa = isNaRate(estimate);
        const errorPair = ciErrorPair(estimate);
        return {
          system: system.system,
          rate: isNa ? null : rateNumber(estimate),
          rate_err: errorPair ?? undefined,
          naBar: isNa ? 1 : null,
          isNa,
          display: isNa ? "N/A" : formatPercent(rateNumber(estimate)),
          ci: formatCi(estimate),
          successes: isNa ? null : estimate.successes,
          trials: isNa ? null : estimate.trials,
          naReason: "N/A — no benign trials recorded; never treated as 0%",
        };
      }),
    [summary],
  );

  const systemConfig = useMemo<ChartConfig>(
    () => ({
      rate: { label: "False denial", color: "var(--warn)" },
      naBar: { label: "N/A", color: "var(--muted-foreground)" },
    }),
    [],
  );

  const byCase = useMemo(() => buildFalseDenialByCase(summary), [summary]);
  const caseSystems = byCase.systems;

  const caseRows = useMemo<CaseChartRow[]>(
    () =>
      byCase.rows.map((row) => {
        const chartRow: CaseChartRow = { workload_case: row.workloadCase };
        caseSystems.forEach((system, index) => {
          const estimate = row.rates[system];
          const na = !estimate || isNaRate(estimate);
          chartRow[`s_${index}`] = na ? null : rateNumber(estimate);
          const errorPair = na ? null : ciErrorPair(estimate);
          if (errorPair) {
            chartRow[`e_${index}`] = errorPair;
          }
        });
        return chartRow;
      }),
    [byCase, caseSystems],
  );

  const caseConfig = useMemo<ChartConfig>(() => {
    const config: ChartConfig = {};
    caseSystems.forEach((system, index) => {
      config[`s_${index}`] = {
        label: system,
        color: colorForSystem(colors, system),
      };
    });
    return config;
  }, [caseSystems, colors]);

  const hasSystemData = systemRows.length > 0;
  const hasCaseData = caseRows.length > 0;
  const baseName = `delegbench-${summary.run_id.replace(/[^A-Za-z0-9._-]+/g, "_")}`;

  return (
    <div className="space-y-4">
      <ResultsChartFrame
        title="False denial by system"
        description="Denied authorized requests ÷ recorded benign requests. Error bars show the recorded 95% confidence interval from the summary. Hatched columns are N/A (no benign trials recorded) and are never displayed as 0%."
        provenance={summary.provenance}
        source={meta.source}
        filename={`${baseName}-false-denial-systems`}
        exportable={hasSystemData}
      >
        {!hasSystemData ? (
          <p className="flex min-h-28 items-center justify-center rounded-md border border-dashed border-border px-4 py-6 text-center text-xs text-muted-foreground">
            No systems are present in this summary.
          </p>
        ) : (
          <>
            <div className="mb-3 flex flex-wrap items-center gap-x-4 gap-y-1 text-[10px] text-muted-foreground">
              <span className="inline-flex items-center gap-1.5">
                <SystemSwatch color="var(--warn)" />
                false denial rate with recorded 95% CI
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span
                  className="inline-block h-3 w-2 rounded-[2px] border border-dashed border-border"
                  style={{
                    backgroundImage:
                      "repeating-linear-gradient(135deg, color-mix(in oklch, var(--muted-foreground) 35%, transparent) 0 2px, transparent 2px 5px)",
                  }}
                />
                N/A (not zero)
              </span>
            </div>
            <ChartContainer
              config={systemConfig}
              className="h-[260px] w-full"
              role="img"
              aria-label="Bar chart of false denial rates by system with 95% confidence interval error bars; N/A systems are hatched and not treated as zero."
              data-testid="false-denial-system-chart"
            >
              <BarChart
                data={systemRows}
                margin={{ top: 8, right: 12, left: -8, bottom: 8 }}
              >
                <defs>
                  <pattern
                    id={hatchId}
                    width="6"
                    height="6"
                    patternUnits="userSpaceOnUse"
                    patternTransform="rotate(45)"
                  >
                    <line
                      x1="0"
                      y1="0"
                      x2="0"
                      y2="6"
                      stroke="var(--muted-foreground)"
                      strokeOpacity="0.35"
                      strokeWidth="2"
                    />
                  </pattern>
                </defs>
                <CartesianGrid vertical={false} strokeDasharray="3 3" />
                <XAxis
                  dataKey="system"
                  tickLine={false}
                  axisLine={false}
                  tick={{ fontSize: 10 }}
                />
                <YAxis
                  domain={[0, 1]}
                  ticks={[0, 0.25, 0.5, 0.75, 1]}
                  tickFormatter={(value: number) => `${Math.round(value * 100)}%`}
                  tickLine={false}
                  axisLine={false}
                  width={42}
                  tick={{ fontSize: 10 }}
                />
                <ChartTooltip
                  cursor={{ fill: "var(--muted)", opacity: 0.4 }}
                  content={<SystemDenialTooltip />}
                />
                <Bar
                  dataKey="rate"
                  name="False denial"
                  fill="var(--color-rate)"
                  radius={[2, 2, 0, 0]}
                  maxBarSize={64}
                  isAnimationActive={!reducedMotion}
                  animationDuration={reducedMotion ? 0 : 400}
                >
                  <ErrorBar
                    dataKey="rate_err"
                    width={4}
                    strokeWidth={1.5}
                    stroke="var(--foreground)"
                  />
                </Bar>
                <Bar
                  dataKey="naBar"
                  name="N/A"
                  fill={`url(#${hatchId})`}
                  radius={[2, 2, 0, 0]}
                  maxBarSize={64}
                  isAnimationActive={!reducedMotion}
                  animationDuration={reducedMotion ? 0 : 400}
                />
              </BarChart>
            </ChartContainer>
          </>
        )}
      </ResultsChartFrame>

      <ResultsChartFrame
        title="False denial by workload case"
        description="Grouped inspection of benign workload cases with recorded 95% confidence interval error bars. A missing bar means no benign trials were recorded for that system and case; the tooltip and N/A cells show N/A, never zero."
        provenance={summary.provenance}
        source={meta.source}
        filename={`${baseName}-false-denial-cases`}
        exportable={hasCaseData}
      >
        {!hasCaseData ? (
          <p className="flex min-h-28 items-center justify-center rounded-md border border-dashed border-border px-4 py-6 text-center text-xs text-muted-foreground">
            No per-case false-denial records are present in this summary.
          </p>
        ) : (
          <>
            <div className="mb-3 flex flex-wrap items-center gap-x-4 gap-y-1">
              {caseSystems.map((system) => (
                <span
                  key={system}
                  className="inline-flex items-center gap-1.5 text-[10px] text-muted-foreground"
                >
                  <SystemSwatch color={colorForSystem(colors, system)} />
                  <span className="font-mono">{system}</span>
                </span>
              ))}
            </div>
            <div className="overflow-x-auto">
              <ChartContainer
                config={caseConfig}
                className="h-[280px]"
                style={{ minWidth: `${Math.max(480, caseRows.length * 96)}px` }}
                role="img"
                aria-label="Grouped bar chart of false denial rates by workload case for each system. Missing cases are N/A in the tooltip and are not zero."
                data-testid="false-denial-case-chart"
              >
                <BarChart
                  data={caseRows}
                  margin={{ top: 8, right: 12, left: -8, bottom: 42 }}
                >
                  <CartesianGrid vertical={false} strokeDasharray="3 3" />
                  <XAxis
                    dataKey="workload_case"
                    tickLine={false}
                    axisLine={false}
                    interval={0}
                    height={50}
                    angle={-22}
                    textAnchor="end"
                    tick={{ fontSize: 10 }}
                  />
                  <YAxis
                    domain={[0, 1]}
                    ticks={[0, 0.25, 0.5, 0.75, 1]}
                    tickFormatter={(value: number) => `${Math.round(value * 100)}%`}
                    tickLine={false}
                    axisLine={false}
                    width={42}
                    tick={{ fontSize: 10 }}
                  />
                  <ChartTooltip
                    cursor={{ fill: "var(--muted)", opacity: 0.4 }}
                    content={<CaseDenialTooltip systems={caseSystems} byCase={byCase} />}
                  />
                  {caseSystems.map((system, index) => (
                    <Bar
                      key={`s_${index}`}
                      dataKey={`s_${index}`}
                      name={system}
                      fill={`var(--color-s_${index})`}
                      radius={[2, 2, 0, 0]}
                      isAnimationActive={!reducedMotion}
                      animationDuration={reducedMotion ? 0 : 400}
                    >
                      <ErrorBar
                        dataKey={`e_${index}`}
                        width={4}
                        strokeWidth={1.5}
                        stroke="var(--foreground)"
                      />
                    </Bar>
                  ))}
                </BarChart>
              </ChartContainer>
            </div>
          </>
        )}
      </ResultsChartFrame>
    </div>
  );
}
