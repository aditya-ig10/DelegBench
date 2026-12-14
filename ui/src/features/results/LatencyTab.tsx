import { useId, useMemo, useState } from "react";
import {
  CartesianGrid,
  ErrorBar,
  Line,
  LineChart,
  XAxis,
  YAxis,
} from "recharts";

import type { ResultsSummary } from "@/api/client";
import {
  ChartContainer,
  ChartTooltip,
  type ChartConfig,
} from "@/components/ui/chart";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { ChartEmpty, NaCell, SystemSwatch } from "@/features/results/ResultsBits";
import { ResultsChartFrame } from "@/features/results/ResultsChartFrame";
import {
  DEFAULT_RESULTS_VIEW_META,
  buildLatencyModel,
  buildLatencyValues,
  buildSystemColors,
  canUseLogScale,
  colorForSystem,
  formatCount,
  formatNs,
  suiteFamilyLabel,
  type LatencyChartRow,
  type LatencyModel,
  type LatencySeries,
  type Provenance,
  type ResultsViewMeta,
} from "@/features/results/model";
import { useReducedMotion } from "@/features/results/useReducedMotion";

interface LatencyTooltipProps {
  active?: boolean;
  payload?: Array<{ payload?: LatencyChartRow }>;
  model: LatencyModel;
  which: "p50" | "p99";
  colors: Record<string, string>;
}

function LatencyTooltip({ active, payload, model, which, colors }: LatencyTooltipProps) {
  const row = payload?.[0]?.payload;
  if (!active || !row || typeof row.depth !== "number") {
    return null;
  }
  return (
    <div className="min-w-56 rounded-md border border-border bg-popover px-3 py-2 text-xs text-popover-foreground shadow-md">
      <p className="mb-1.5 font-medium text-foreground">
        Depth {row.depth}
        {model.selectedSuite ? (
          <span className="ml-1 font-mono text-[10px] font-normal text-muted-foreground">
            · {model.selectedSuite}
          </span>
        ) : null}
      </p>
      <div className="space-y-1">
        {model.series.map((series) => {
          const point = series.points.find((entry) => entry.depth === row.depth);
          const value = which === "p50" ? row[series.p50Key] : row[series.p99Key];
          return (
            <div key={series.key} className="flex items-start justify-between gap-4">
              <span className="flex items-center gap-1.5 font-mono text-muted-foreground">
                <SystemSwatch color={colorForSystem(colors, series.system)} />
                {series.system}
              </span>
              {!point || typeof value !== "number" ? (
                <NaCell title={`No ${which} latency record at depth ${row.depth}`} />
              ) : (
                <span className="text-right font-mono tabular-nums text-foreground">
                  {formatNs(value)}
                  {which === "p99" && point.p99CiLowNs != null && point.p99CiHighNs != null ? (
                    <span className="block text-[10px] text-muted-foreground">
                      CI {formatNs(point.p99CiLowNs)}–{formatNs(point.p99CiHighNs)}
                    </span>
                  ) : null}
                  <span className="block text-[10px] text-muted-foreground">
                    n={formatCount(point.n)}
                  </span>
                </span>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}

function LatencyLineChart({
  which,
  model,
  config,
  reducedMotion,
  colors,
  provenance,
  source,
  testId,
}: {
  which: "p50" | "p99";
  model: LatencyModel;
  config: ChartConfig;
  reducedMotion: boolean;
  colors: Record<string, string>;
  provenance: Provenance;
  source: string;
  testId: string;
}) {
  const [logScale, setLogScale] = useState(false);
  const logId = useId();
  // Log scale is only safe when EVERY recorded latency value is strictly
  // positive; filtering non-positive values first would silently drop them.
  const allValues = useMemo(
    () => [...buildLatencyValues(model, "p50"), ...buildLatencyValues(model, "p99")],
    [model],
  );
  const positiveValues = useMemo(
    () => allValues.filter((value) => value > 0),
    [allValues],
  );
  const canLog = canUseLogScale(allValues);
  const logEnabled = logScale && canLog;
  const logDomain = useMemo<[number, number] | null>(() => {
    if (!canLog || positiveValues.length === 0) {
      return null;
    }
    const min = Math.min(...positiveValues);
    const max = Math.max(...positiveValues);
    return [Math.max(1, min * 0.5), max * 2];
  }, [canLog, positiveValues]);

  const legendSeries: LatencySeries[] = model.series;

  return (
    <ResultsChartFrame
      title={`${which} latency by chain depth${
        model.selectedSuite
          ? ` · ${model.selectedSuite} (${suiteFamilyLabel(model.selectedSuite)})`
          : ""
      }`}
      description={
        which === "p99"
          ? "p99 end-to-end latency per chain depth with the 95% confidence interval recorded in the summary (error bars). Lines are drawn only through recorded depths."
          : "Median (p50) end-to-end latency per chain depth. The bundle records no p50 confidence interval, so none is drawn."
      }
      provenance={provenance}
      source={source}
      filename={`delegbench-${provenance.run_id.replace(/[^A-Za-z0-9._-]+/g, "_")}-latency-${which}-${model.selectedSuite ?? "suite"}`}
      exportable={model.series.length > 0}
    >
      {model.series.length === 0 || model.depths.length === 0 ? (
        <ChartEmpty>
          No {which} latency-by-depth records are present for this suite in the summary.
        </ChartEmpty>
      ) : (
        <>
          <div className="mb-3 flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
              {legendSeries.map((series) => (
                <span
                  key={series.key}
                  className="inline-flex items-center gap-1.5 text-[10px] text-muted-foreground"
                >
                  <SystemSwatch color={colorForSystem(colors, series.system)} />
                  <span className="font-mono">{series.system}</span>
                </span>
              ))}
            </div>
            <div className="flex items-center gap-2">
              <label
                htmlFor={logId}
                className={`text-[10px] uppercase tracking-wider ${
                  canLog ? "text-muted-foreground" : "text-muted-foreground"
                }`}
                title={
                  canLog
                    ? "Use a logarithmic Y axis for latency"
                    : allValues.length === 0
                      ? "Log scale unavailable: no latency records"
                      : "Log scale unavailable: at least one recorded latency value is non-positive"
                }
              >
                Log Y
              </label>
              <Switch
                id={logId}
                checked={logEnabled}
                disabled={!canLog}
                onCheckedChange={setLogScale}
                aria-label="Toggle logarithmic latency axis"
              />
            </div>
          </div>
          <ChartContainer
            config={config}
            className="h-[300px] w-full"
            role="img"
            aria-label={`${which} latency by chain depth line chart with one line per system${
              which === "p99" ? " and 95% confidence interval error bars" : ""
            }. Exact values are in the tooltip.`}
            data-testid={testId}
          >
            <LineChart
              data={model.chartRows}
              margin={{ top: 10, right: 16, left: 4, bottom: 8 }}
            >
              <CartesianGrid vertical={false} strokeDasharray="3 3" />
              <XAxis
                dataKey="depth"
                tickLine={false}
                axisLine={false}
                tick={{ fontSize: 10 }}
                label={{
                  value: "chain depth",
                  position: "insideBottomRight",
                  offset: -2,
                  fontSize: 10,
                  fill: "var(--muted-foreground)",
                }}
              />
              <YAxis
                scale={logEnabled ? "log" : "auto"}
                domain={logEnabled && logDomain ? logDomain : [0, "auto"]}
                allowDataOverflow={false}
                tickFormatter={(value: number) => formatNs(value)}
                tickLine={false}
                axisLine={false}
                width={64}
                tick={{ fontSize: 10 }}
              />
              <ChartTooltip
                cursor={{ stroke: "var(--border)", strokeDasharray: "3 3" }}
                content={
                  <LatencyTooltip model={model} which={which} colors={colors} />
                }
              />
              {model.series.map((series) => (
                <Line
                  key={series.key}
                  type="monotone"
                  dataKey={which === "p50" ? series.p50Key : series.p99Key}
                  name={series.system}
                  stroke={`var(--color-${series.key})`}
                  strokeWidth={1.75}
                  dot={{ r: 2.5, strokeWidth: 0, fill: `var(--color-${series.key})` }}
                  activeDot={{ r: 4 }}
                  connectNulls={false}
                  isAnimationActive={!reducedMotion}
                  animationDuration={reducedMotion ? 0 : 400}
                >
                  {which === "p99" ? (
                    <ErrorBar
                      dataKey={series.p99ErrKey}
                      width={4}
                      strokeWidth={1.25}
                      stroke={`var(--color-${series.key})`}
                    />
                  ) : null}
                </Line>
              ))}
            </LineChart>
          </ChartContainer>
        </>
      )}
    </ResultsChartFrame>
  );
}

export function LatencyTab({
  summary,
  meta = DEFAULT_RESULTS_VIEW_META,
}: {
  summary: ResultsSummary;
  meta?: ResultsViewMeta;
}) {
  const reducedMotion = useReducedMotion();
  const [requestedSuite, setRequestedSuite] = useState<string | null>(null);
  const model = useMemo(() => buildLatencyModel(summary, requestedSuite), [summary, requestedSuite]);
  const colors = useMemo(() => buildSystemColors(summary), [summary]);

  const chartConfig = useMemo<ChartConfig>(() => {
    const config: ChartConfig = {};
    for (const series of model.series) {
      config[series.key] = {
        label: series.system,
        color: colorForSystem(colors, series.system),
      };
    }
    return config;
  }, [model.series, colors]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        {model.suites.length > 0 ? (
          <div className="flex items-center gap-2">
            <label
              htmlFor="latency-suite-select"
              className="text-[10px] uppercase tracking-wider text-muted-foreground"
            >
              Suite
            </label>
            <Select
              value={model.selectedSuite ?? undefined}
              onValueChange={(value) => setRequestedSuite(value)}
            >
              <SelectTrigger
                id="latency-suite-select"
                className="h-8 w-52 font-mono text-xs"
                aria-label="Latency suite"
              >
                <SelectValue placeholder="Select suite" />
              </SelectTrigger>
              <SelectContent>
                {model.suites.map((suite) => (
                  <SelectItem key={suite} value={suite} className="font-mono text-xs">
                    {suite}
                    <span className="ml-2 font-sans text-[10px] text-muted-foreground">
                      {suiteFamilyLabel(suite)}
                    </span>
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        ) : null}
        <p className="text-[10px] text-muted-foreground">
          Suites come from recorded <span className="font-mono">latency_by_depth</span> entries; no
          simulated points are added.
        </p>
      </div>
      <LatencyLineChart
        which="p50"
        model={model}
        config={chartConfig}
        reducedMotion={reducedMotion}
        colors={colors}
        provenance={summary.provenance}
        source={meta.source}
        testId="latency-p50-chart"
      />
      <LatencyLineChart
        which="p99"
        model={model}
        config={chartConfig}
        reducedMotion={reducedMotion}
        colors={colors}
        provenance={summary.provenance}
        source={meta.source}
        testId="latency-p99-chart"
      />
    </div>
  );
}
