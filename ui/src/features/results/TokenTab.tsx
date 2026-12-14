import { useId, useMemo, useState } from "react";
import { CartesianGrid, Line, LineChart, XAxis, YAxis } from "recharts";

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
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { ChartEmpty, NaCell, SystemSwatch } from "@/features/results/ResultsBits";
import { ResultsChartFrame } from "@/features/results/ResultsChartFrame";
import {
  DEFAULT_RESULTS_VIEW_META,
  buildSystemColors,
  buildTokenModel,
  buildTokenValues,
  canUseLogScale,
  colorForSystem,
  formatBytes,
  formatCount,
  suiteFamilyLabel,
  type ResultsViewMeta,
  type TokenChartRow,
  type TokenModel,
} from "@/features/results/model";
import { useReducedMotion } from "@/features/results/useReducedMotion";

function formatDelta(bytes: number | null | undefined): string {
  if (bytes == null || !Number.isFinite(bytes)) {
    return "N/A";
  }
  if (bytes > 0) {
    return `+${formatBytes(bytes)}`;
  }
  return formatBytes(bytes);
}

interface TokenTooltipProps {
  active?: boolean;
  payload?: Array<{ payload?: TokenChartRow }>;
  model: TokenModel;
  colors: Record<string, string>;
}

function TokenTooltip({ active, payload, model, colors }: TokenTooltipProps) {
  const row = payload?.[0]?.payload;
  if (!active || !row || typeof row.depth !== "number") {
    return null;
  }
  return (
    <div className="min-w-60 rounded-md border border-border bg-popover px-3 py-2 text-xs text-popover-foreground shadow-md">
      <p className="mb-1.5 font-medium text-foreground">Depth {row.depth}</p>
      <div className="space-y-1">
        {model.series.map((series) => {
          const point = series.points.find((entry) => entry.depth === row.depth);
          const value = row[series.meanKey];
          return (
            <div key={series.key} className="flex items-start justify-between gap-4">
              <span className="flex items-center gap-1.5 font-mono text-muted-foreground">
                <SystemSwatch color={colorForSystem(colors, series.system)} />
                {series.system}
              </span>
              {!point || typeof value !== "number" ? (
                <NaCell title={`No token-size record at depth ${row.depth}`} />
              ) : (
                <span className="text-right font-mono tabular-nums text-foreground">
                  {formatBytes(point.meanBytes)} mean
                  <span className="block text-[10px] text-muted-foreground">
                    p50 {formatBytes(point.p50Bytes)} · p99 {formatBytes(point.p99Bytes)}
                  </span>
                  <span className="block text-[10px] text-muted-foreground">
                    per-hop delta {formatDelta(point.perHopDeltaBytes)} · n={formatCount(point.n)}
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

export function TokenTab({
  summary,
  meta = DEFAULT_RESULTS_VIEW_META,
}: {
  summary: ResultsSummary;
  meta?: ResultsViewMeta;
}) {
  const reducedMotion = useReducedMotion();
  const [requestedSuite, setRequestedSuite] = useState<string | null>(null);
  const [logScale, setLogScale] = useState(false);
  const logId = useId();
  const model = useMemo(() => buildTokenModel(summary, requestedSuite), [summary, requestedSuite]);
  const colors = useMemo(() => buildSystemColors(summary), [summary]);

  const chartConfig = useMemo<ChartConfig>(() => {
    const config: ChartConfig = {};
    for (const series of model.series) {
      config[series.meanKey] = {
        label: series.system,
        color: colorForSystem(colors, series.system),
      };
    }
    return config;
  }, [model.series, colors]);

  // Log scale is only safe when EVERY recorded token-size value is strictly
  // positive; filtering non-positive values first would silently drop them.
  const allValues = useMemo(() => buildTokenValues(model), [model]);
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

  const hasData = model.series.length > 0 && model.depths.length > 0;
  const baseName = `delegbench-${summary.provenance.run_id.replace(/[^A-Za-z0-9._-]+/g, "_")}`;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3">
          {model.suites.length > 0 ? (
            <div className="flex items-center gap-2">
              <label
                htmlFor="token-suite-select"
                className="text-[10px] uppercase tracking-wider text-muted-foreground"
              >
                Suite
              </label>
              <Select
                value={model.selectedSuite ?? undefined}
                onValueChange={(value) => setRequestedSuite(value)}
              >
                <SelectTrigger
                  id="token-suite-select"
                  className="h-8 w-52 font-mono text-xs"
                  aria-label="Token-size suite"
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
          <p className="max-w-prose text-[10px] leading-relaxed text-muted-foreground">
            Suites and depths come from recorded <span className="font-mono">token_bytes_by_depth</span>{" "}
            entries only.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <label
            htmlFor={logId}
            className={`text-[10px] uppercase tracking-wider ${
              canLog ? "text-muted-foreground" : "text-muted-foreground"
            }`}
            title={
              canLog
                ? "Use a logarithmic Y axis for token bytes"
                : allValues.length === 0
                  ? "Log scale unavailable: no token-size records"
                  : "Log scale unavailable: at least one recorded token-size value is non-positive"
            }
          >
            Log Y
          </label>
          <Switch
            id={logId}
            checked={logEnabled}
            disabled={!canLog}
            onCheckedChange={setLogScale}
            aria-label="Toggle logarithmic token-size axis"
          />
        </div>
      </div>

      <ResultsChartFrame
        title={`Token size by chain depth${
          model.selectedSuite
            ? ` · ${model.selectedSuite} (${suiteFamilyLabel(model.selectedSuite)})`
            : ""
        }`}
        description={
          meta.seedFiltered
            ? "Mean serialized token bytes per delegation chain depth, recomputed from the selected seed subset's decisions (mean, p50, p99 and per-hop delta; nearest-rank percentiles matching the harness). N/A is preserved where no records exist."
            : "Mean serialized token bytes recorded at each delegation chain depth. The table below shows the recorded per-hop delta bytes (not recomputed) and preserves N/A where the harness recorded none."
        }
        provenance={summary.provenance}
        source={meta.source}
        filename={`${baseName}-token-bytes${model.selectedSuite ? `-${model.selectedSuite}` : ""}`}
        exportable={hasData}
      >
        {!hasData ? (
          <ChartEmpty>
            No token-size-by-depth records are present in this summary
            {model.selectedSuite ? ` for suite ${model.selectedSuite}` : ""}.
          </ChartEmpty>
        ) : (
          <div className="space-y-5">
            <div>
              <div className="mb-2 flex flex-wrap items-center gap-x-3 gap-y-1">
                {model.series.map((series) => (
                  <span
                    key={series.key}
                    className="inline-flex items-center gap-1.5 text-[10px] text-muted-foreground"
                  >
                    <SystemSwatch color={colorForSystem(colors, series.system)} />
                    <span className="font-mono">{series.system} · mean bytes</span>
                  </span>
                ))}
              </div>
              <ChartContainer
                config={chartConfig}
                className="h-[300px] w-full"
                role="img"
                aria-label="Line chart of mean token bytes by chain depth for each system. Exact mean, p50, p99 and per-hop delta values are available in the tooltip and table."
                data-testid="token-bytes-chart"
              >
                <LineChart
                  data={model.chartRows}
                  margin={{ top: 10, right: 16, left: 8, bottom: 8 }}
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
                    tickFormatter={(value: number) => formatBytes(value)}
                    tickLine={false}
                    axisLine={false}
                    width={68}
                    tick={{ fontSize: 10 }}
                  />
                  <ChartTooltip
                    cursor={{ stroke: "var(--border)", strokeDasharray: "3 3" }}
                    content={<TokenTooltip model={model} colors={colors} />}
                  />
                  {model.series.map((series) => (
                    <Line
                      key={series.key}
                      type="monotone"
                      dataKey={series.meanKey}
                      name={series.system}
                      stroke={`var(--color-${series.meanKey})`}
                      strokeWidth={1.75}
                      dot={{ r: 2.5, strokeWidth: 0, fill: `var(--color-${series.meanKey})` }}
                      activeDot={{ r: 4 }}
                      connectNulls={false}
                      isAnimationActive={!reducedMotion}
                      animationDuration={reducedMotion ? 0 : 400}
                    />
                  ))}
                </LineChart>
              </ChartContainer>
            </div>

            <div>
              <h4 className="mb-2 text-xs font-medium tracking-tight text-foreground">
                Per-hop token size delta ·{" "}
                <span className="font-mono text-[11px] font-normal text-muted-foreground">
                  {model.selectedSuite}
                </span>
              </h4>
              <div className="overflow-x-auto rounded-md border border-border/70">
                <Table>
                  <TableHeader className="bg-muted/30">
                    <TableRow className="hover:bg-transparent">
                      <TableHead className="h-8 text-[10px] uppercase tracking-wider">
                        Depth
                      </TableHead>
                      {model.series.map((series) => (
                        <TableHead
                          key={series.key}
                          className="h-8 text-[10px] uppercase tracking-wider"
                        >
                          <span className="inline-flex items-center gap-1.5">
                            <SystemSwatch color={colorForSystem(colors, series.system)} />
                            <span className="font-mono">{series.system}</span>
                          </span>
                        </TableHead>
                      ))}
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {model.perHopDeltas.map((row) => (
                      <TableRow key={row.depth}>
                        <TableCell className="py-2 font-mono text-xs tabular-nums">
                          {row.depth}
                        </TableCell>
                        {model.series.map((series) => {
                          const value = row.values[series.system];
                          const point = series.points.find((entry) => entry.depth === row.depth);
                          return (
                            <TableCell key={series.key} className="py-2">
                              {value == null || !point ? (
                                <NaCell title="No recorded per-hop delta for this system and depth" />
                              ) : (
                                <span className="font-mono text-xs tabular-nums text-foreground">
                                  {formatDelta(value)}
                                </span>
                              )}
                            </TableCell>
                          );
                        })}
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
              <p className="mt-1.5 text-[10px] leading-relaxed text-muted-foreground">
                {meta.seedFiltered ? (
                  <>
                    Delta = current depth mean − previous depth mean within the suite, recomputed
                    from the selected seeds&apos; decisions; a missing record is N/A and is not
                    replaced with zero.
                  </>
                ) : (
                  <>
                    Values are read from <span className="font-mono">per_hop_delta_bytes</span>; a
                    missing record is N/A and is not replaced with zero.
                  </>
                )}
              </p>
            </div>
          </div>
        )}
      </ResultsChartFrame>
    </div>
  );
}
