import { useMemo } from "react";
import { Area, CartesianGrid, ComposedChart, Line, XAxis, YAxis } from "recharts";

import type { ResultsSummary } from "@/api/client";
import {
  ChartContainer,
  ChartTooltip,
  type ChartConfig,
} from "@/components/ui/chart";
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
  buildAdaptiveModel,
  buildSystemColors,
  colorForSystem,
  formatCi,
  formatCount,
  formatPercent,
  formatRateEstimate,
  isNaRate,
  type AdaptiveChartRow,
  type AdaptiveModel,
  type ResultsViewMeta,
} from "@/features/results/model";
import { useReducedMotion } from "@/features/results/useReducedMotion";

interface AdaptiveTooltipProps {
  active?: boolean;
  payload?: Array<{ payload?: AdaptiveChartRow }>;
  model: AdaptiveModel;
}

function AdaptiveTooltip({ active, payload, model }: AdaptiveTooltipProps) {
  const row = payload?.[0]?.payload;
  if (!active || !row || typeof row.queries !== "number") {
    return null;
  }
  return (
    <div className="min-w-64 rounded-md border border-border bg-popover px-3 py-2 text-xs text-popover-foreground shadow-md">
      <p className="mb-1.5 font-medium text-foreground">
        Query budget {formatCount(row.queries)}
      </p>
      <div className="space-y-2">
        {model.curves.map((curve) => {
          const point = curve.points.find((entry) => entry.queries === row.queries);
          return (
            <div key={curve.key} className="space-y-0.5">
              <div className="flex items-center gap-1.5 font-mono text-[10px] text-muted-foreground">
                <SystemSwatch color={curve.color} />
                {curve.label}
              </div>
              {!point || point.rate == null || isNaRate(point.success) ? (
                <div className="flex items-center gap-1.5">
                  <NaCell title="No recorded adaptive success estimate at this budget" />
                </div>
              ) : (
                <>
                  <p className="font-mono tabular-nums text-foreground">
                    attacker success {formatRateEstimate(point.success)}
                    {point.ciLow != null && point.ciHigh != null
                      ? ` · 95% CI ${formatPercent(point.ciLow)}–${formatPercent(point.ciHigh)}`
                      : " · CI N/A"}
                  </p>
                  <p className="font-mono text-[10px] tabular-nums text-muted-foreground">
                    {formatCount(point.success.successes)}/{formatCount(point.success.trials)}{" "}
                    successful · {formatCount(point.attempts)} attempts
                  </p>
                </>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}

export function AdaptiveTab({
  summary,
  meta = DEFAULT_RESULTS_VIEW_META,
}: {
  summary: ResultsSummary;
  meta?: ResultsViewMeta;
}) {
  const reducedMotion = useReducedMotion();
  const model = useMemo(() => buildAdaptiveModel(summary), [summary]);
  const colors = useMemo(() => buildSystemColors(summary), [summary]);

  const chartConfig = useMemo<ChartConfig>(() => {
    const config: ChartConfig = {};
    for (const curve of model.curves) {
      config[curve.key] = {
        label: curve.label,
        color: curve.color || colorForSystem(colors, curve.system),
      };
    }
    return config;
  }, [model.curves, colors]);

  const strategyRows = useMemo(
    () =>
      model.curves.flatMap((curve) =>
        curve.points.flatMap((point) =>
          point.strategies.map((strategy) => ({
            key: `${curve.key}-${point.queries}-${strategy.strategy}`,
            system: curve.system,
            suite: curve.suite,
            queries: point.queries,
            strategy: strategy.strategy,
            attempts: strategy.attempts,
            success: strategy.success,
          })),
        ),
      ),
    [model.curves],
  );

  const hasData = model.curves.length > 0 && model.budgets.length > 0;
  const baseName = `delegbench-${summary.provenance.run_id.replace(/[^A-Za-z0-9._-]+/g, "_")}`;

  return (
    <div className="space-y-4">
      <ResultsChartFrame
        title="Adaptive attacker success vs query budget"
        description="Recorded attacker success for each adaptive curve, with the 95% confidence interval from the summary shaded as a band (Wilson interval from the recorded counts; not a fitted curve). Only recorded budgets are plotted."
        provenance={summary.provenance}
        source={meta.source}
        filename={`${baseName}-adaptive`}
        exportable={hasData}
      >
        {!hasData ? (
          <ChartEmpty>
            {meta.seedFiltered
              ? "Adaptive attacker curves are not recomputed for a seed subset: adaptive decisions are not written to the decision log. Clear the seed filter to view the all-seed adaptive curves."
              : "No adaptive attack curves were recorded in this run, so no budget curve is shown."}
          </ChartEmpty>
        ) : (
          <>
            <div className="mb-3 flex flex-wrap items-center gap-x-4 gap-y-1 text-[10px] text-muted-foreground">
              {model.curves.map((curve) => (
                <span key={curve.key} className="inline-flex items-center gap-1.5">
                  <SystemSwatch color={curve.color} />
                  <span className="font-mono">{curve.label}</span>
                </span>
              ))}
              <span className="inline-flex items-center gap-1.5">
                <span
                  className="inline-block h-2 w-4 rounded-sm opacity-30"
                  style={{ backgroundColor: "var(--vdap)" }}
                />
                shaded band = recorded 95% CI
              </span>
            </div>
            <ChartContainer
              config={chartConfig}
              className="h-[320px] w-full"
              role="img"
              aria-label="Line chart of adaptive attacker success rate against query budget for each recorded system curve, with shaded 95% confidence interval bands. Exact values and counts are available in the tooltip and strategy table."
              data-testid="adaptive-curve-chart"
            >
              <ComposedChart
                data={model.chartRows}
                margin={{ top: 10, right: 16, left: 0, bottom: 12 }}
              >
                <CartesianGrid vertical={false} strokeDasharray="3 3" />
                <XAxis
                  dataKey="budget"
                  tickLine={false}
                  axisLine={false}
                  tick={{ fontSize: 10 }}
                  tickFormatter={(value: string | number) => formatCount(Number(value))}
                  label={{
                    value: "query budget",
                    position: "insideBottom",
                    offset: -8,
                    fontSize: 10,
                    fill: "var(--muted-foreground)",
                  }}
                />
                <YAxis
                  domain={[0, 1]}
                  ticks={[0, 0.25, 0.5, 0.75, 1]}
                  tickFormatter={(value: number) => `${Math.round(value * 100)}%`}
                  tickLine={false}
                  axisLine={false}
                  width={42}
                  tick={{ fontSize: 10 }}
                  label={{
                    value: "attacker success",
                    angle: -90,
                    position: "insideLeft",
                    fontSize: 10,
                    fill: "var(--muted-foreground)",
                  }}
                />
                <ChartTooltip
                  cursor={{ stroke: "var(--border)", strokeDasharray: "3 3" }}
                  content={<AdaptiveTooltip model={model} />}
                />
                {model.curves.map((curve) => (
                  <Area
                    key={`${curve.key}-band`}
                    dataKey={`${curve.key}__low`}
                    stackId={`band-${curve.key}`}
                    stroke="none"
                    fill="transparent"
                    fillOpacity={0}
                    activeDot={false}
                    isAnimationActive={false}
                    legendType="none"
                    tooltipType="none"
                    connectNulls={false}
                  />
                ))}
                {model.curves.map((curve) => (
                  <Area
                    key={`${curve.key}-width`}
                    dataKey={`${curve.key}__width`}
                    stackId={`band-${curve.key}`}
                    stroke="none"
                    fill={curve.color || colorForSystem(colors, curve.system)}
                    fillOpacity={0.14}
                    activeDot={false}
                    isAnimationActive={false}
                    legendType="none"
                    tooltipType="none"
                    connectNulls={false}
                  />
                ))}
                {model.curves.map((curve) => (
                  <Line
                    key={curve.key}
                    type="monotone"
                    dataKey={curve.key}
                    name={curve.label}
                    stroke={curve.color || colorForSystem(colors, curve.system)}
                    strokeWidth={1.75}
                    dot={{
                      r: 2.5,
                      strokeWidth: 0,
                      fill: curve.color || colorForSystem(colors, curve.system),
                    }}
                    activeDot={{ r: 4 }}
                    connectNulls={false}
                    isAnimationActive={!reducedMotion}
                    animationDuration={reducedMotion ? 0 : 400}
                  />
                ))}
              </ComposedChart>
            </ChartContainer>
          </>
        )}
      </ResultsChartFrame>

      {model.hasAnyStrategyBreakdown ? (
        <ResultsChartFrame
          title="Adaptive strategy breakdown"
          description="Strategy-level successes recorded with each adaptive budget point. N/A is kept as N/A and never counted as a success or failure."
          provenance={summary.provenance}
          source={meta.source}
          filename={`${baseName}-adaptive-strategies`}
          exportable={false}
        >
          <div
            className="max-h-96 overflow-auto rounded-md border border-border/70"
            data-testid="adaptive-strategy-table"
          >
            <Table>
              <TableHeader className="sticky top-0 z-10 bg-muted/80 backdrop-blur">
                <TableRow className="hover:bg-transparent">
                  <TableHead className="h-8 text-[10px] uppercase tracking-wider">System</TableHead>
                  <TableHead className="h-8 text-[10px] uppercase tracking-wider">Budget</TableHead>
                  <TableHead className="h-8 text-[10px] uppercase tracking-wider">Strategy</TableHead>
                  <TableHead className="h-8 text-right text-[10px] uppercase tracking-wider">
                    Attempts
                  </TableHead>
                  <TableHead className="h-8 text-right text-[10px] uppercase tracking-wider">
                    Success
                  </TableHead>
                  <TableHead className="h-8 text-right text-[10px] uppercase tracking-wider">
                    95% CI
                  </TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {strategyRows.map((row) => (
                  <TableRow key={row.key}>
                    <TableCell className="py-2 align-top">
                      <span className="flex items-center gap-1.5">
                        <SystemSwatch color={colorForSystem(colors, row.system)} />
                        <span className="font-mono text-xs text-foreground">{row.system}</span>
                      </span>
                      {row.suite ? (
                        <span className="mt-0.5 block pl-3.5 font-mono text-[10px] text-muted-foreground">
                          {row.suite}
                        </span>
                      ) : null}
                    </TableCell>
                    <TableCell className="py-2 font-mono text-xs tabular-nums">
                      {formatCount(row.queries)}
                    </TableCell>
                    <TableCell className="py-2 font-mono text-xs">{row.strategy}</TableCell>
                    <TableCell className="py-2 text-right font-mono text-xs tabular-nums">
                      {formatCount(row.attempts)}
                    </TableCell>
                    <TableCell className="py-2 text-right">
                      {isNaRate(row.success) ? (
                        <NaCell title="No success estimate recorded for this strategy" />
                      ) : (
                        <span className="font-mono text-xs tabular-nums text-foreground">
                          {formatRateEstimate(row.success)}
                        </span>
                      )}
                    </TableCell>
                    <TableCell className="py-2 text-right">
                      {formatCi(row.success) ? (
                        <span className="font-mono text-xs tabular-nums text-muted-foreground">
                          {formatCi(row.success)}
                        </span>
                      ) : (
                        <span className="font-mono text-xs text-muted-foreground">—</span>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        </ResultsChartFrame>
      ) : hasData ? (
        <p className="px-1 text-[10px] text-muted-foreground">
          Recorded adaptive points in this bundle carry no strategy breakdown, so no strategy table
          is shown.
        </p>
      ) : null}
    </div>
  );
}
