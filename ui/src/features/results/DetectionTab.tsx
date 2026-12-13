import { useMemo } from "react";
import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts";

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
  ATTACK_CLASS_LABELS,
  CAPABILITY_LABELS,
  DEFAULT_RESULTS_VIEW_META,
  buildDetectionClassChart,
  buildDetectionHeatmap,
  buildSystemColors,
  colorForSystem,
  describeDetectionCell,
  formatPercent,
  type AttackClassId,
  type DetectionClassCell,
  type ResultsViewMeta,
} from "@/features/results/model";
import { useReducedMotion } from "@/features/results/useReducedMotion";

const UNCLAIMED_HATCH =
  "repeating-linear-gradient(135deg, color-mix(in oklch, var(--warn) 28%, transparent) 0 2px, transparent 2px 6px)";

interface DetectionTooltipEntry {
  dataKey?: string | number;
  value?: number | string | Array<number | string> | null;
  payload?: { classId?: AttackClassId; label?: string };
}

function DetectionTooltip({
  active,
  payload,
  label,
  heatmap,
  series,
  classes,
  colors,
}: {
  active?: boolean;
  payload?: DetectionTooltipEntry[];
  label?: string | number;
  heatmap: ReturnType<typeof buildDetectionHeatmap>;
  series: ReturnType<typeof buildDetectionClassChart>["series"];
  classes: AttackClassId[];
  colors: Record<string, string>;
}) {
  if (!active || !payload || payload.length === 0) {
    return null;
  }
  const row = payload[0]?.payload;
  const classId = row?.classId;
  const classIndex = classId ? classes.indexOf(classId) : -1;
  const heading = classId
    ? ATTACK_CLASS_LABELS[classId]
    : typeof row?.label === "string"
      ? row.label
      : String(label ?? "");
  return (
    <div className="min-w-52 rounded-md border border-border bg-popover px-3 py-2 text-xs text-popover-foreground shadow-md">
      <p className="mb-1.5 font-medium text-foreground">{heading}</p>
      <div className="space-y-1.5">
        {payload.map((entry) => {
          const item = series.find((candidate) => candidate.key === entry.dataKey);
          if (!item) {
            return null;
          }
          const cell: DetectionClassCell | undefined =
            classIndex >= 0 ? heatmap.rows[item.index]?.cells[classIndex] : undefined;
          const value = typeof entry.value === "number" ? entry.value : null;
          return (
            <div key={String(entry.dataKey)} className="flex items-start justify-between gap-3">
              <span className="flex items-center gap-1.5 text-muted-foreground">
                <SystemSwatch color={colorForSystem(colors, item.system)} />
                {item.system}
              </span>
              <span className="text-right font-mono tabular-nums text-foreground">
                {value == null || !cell || cell.status !== "measured" ? (
                  <NaCell
                    className="border-0 bg-transparent px-0 py-0"
                    title={cell ? describeDetectionCell(cell) : "N/A"}
                  />
                ) : (
                  <>
                    {formatPercent(value)}
                    {cell.ciLow != null && cell.ciHigh != null ? (
                      <span className="block text-[10px] text-muted-foreground">
                        CI {formatPercent(cell.ciLow)}–{formatPercent(cell.ciHigh)}
                      </span>
                    ) : null}
                  </>
                )}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

export function DetectionTab({
  summary,
  meta = DEFAULT_RESULTS_VIEW_META,
}: {
  summary: ResultsSummary;
  meta?: ResultsViewMeta;
}) {
  const reducedMotion = useReducedMotion();
  const heatmap = useMemo(() => buildDetectionHeatmap(summary), [summary]);
  const chart = useMemo(() => buildDetectionClassChart(heatmap), [heatmap]);
  const colors = useMemo(() => buildSystemColors(summary), [summary]);

  const chartConfig = useMemo<ChartConfig>(() => {
    const config: ChartConfig = {};
    for (const series of chart.series) {
      config[series.key] = {
        label: series.system,
        color: colorForSystem(colors, series.system),
      };
    }
    return config;
  }, [chart.series, colors]);

  const chartRows = useMemo(
    () =>
      chart.rows.filter((row) =>
        chart.series.some((series) => typeof row.values[series.key] === "number"),
      ),
    [chart],
  );

  const hasHeatmap = heatmap.classes.length > 0 && heatmap.rows.length > 0;
  const filename = `delegbench-${summary.run_id.replace(/[^A-Za-z0-9._-]+/g, "_")}-detection`;

  return (
    <ResultsChartFrame
      title="Detection by attack class"
      description="Heatmap cells pool recorded all_attacks trials for each attack class and compute a Wilson 95% interval from the pooled counts (not the per-attack interval). Unclaimed classes and N/A cells are never counted as passes."
      provenance={summary.provenance}
      source={meta.source}
      filename={filename}
      exportable={chartRows.length > 0}
      className="overflow-hidden"
      contentClassName="space-y-0 px-0 py-0"
    >
      {!hasHeatmap ? (
        <div className="px-5 py-4">
          <ChartEmpty>
            No attack-class detection records are present in this summary. Nothing is shown rather
            than fabricating a matrix.
          </ChartEmpty>
        </div>
      ) : (
        <>
          <div className="overflow-x-auto border-y border-border/70">
            <Table data-testid="detection-heatmap">
              <caption className="sr-only">
                Detection rate by system and attack class, pooled from by_attack trials.
              </caption>
              <TableHeader className="bg-muted/30">
                <TableRow className="hover:bg-transparent">
                  <TableHead className="sticky left-0 z-10 min-w-32 bg-card px-3 text-[10px] uppercase tracking-wider">
                    System
                  </TableHead>
                  {heatmap.classes.map((classId) => (
                    <TableHead
                      key={classId}
                      className="min-w-[92px] px-2 align-bottom text-[10px] leading-tight font-normal text-muted-foreground"
                    >
                      <span className="block whitespace-nowrap">
                        {ATTACK_CLASS_LABELS[classId]}
                      </span>
                    </TableHead>
                  ))}
                </TableRow>
              </TableHeader>
              <TableBody>
                {heatmap.rows.map((row) => (
                  <TableRow key={row.system} data-testid={`heatmap-row-${row.system}`}>
                    <TableCell className="sticky left-0 z-10 bg-card px-3 py-2 align-middle">
                      <span className="flex items-center gap-1.5">
                        <SystemSwatch color={colorForSystem(colors, row.system)} />
                        <span className="font-mono text-xs font-medium text-foreground">
                          {row.system}
                        </span>
                      </span>
                    </TableCell>
                    {row.cells.map((cell) => {
                      const description = describeDetectionCell(cell);
                      const measured = cell.status === "measured" && cell.rate != null;
                      const intensity = measured ? 10 + Math.round((cell.rate ?? 0) * 52) : 0;
                      return (
                        <TableCell
                          key={cell.classId}
                          title={description}
                          data-testid={`heatmap-cell-${row.system}-${cell.classId}`}
                          data-status={cell.status}
                          className="px-2 py-2 align-middle"
                          style={
                            measured
                              ? {
                                  backgroundColor: `color-mix(in oklch, var(--vdap) ${intensity}%, transparent)`,
                                }
                              : undefined
                          }
                        >
                          {cell.status === "measured" && cell.rate != null ? (
                            <div className="flex flex-col gap-0.5">
                              <span className="font-mono text-xs tabular-nums text-foreground">
                                {formatPercent(cell.rate)}
                              </span>
                              <span className="font-mono text-[9px] tabular-nums text-muted-foreground">
                                {cell.ciLow != null && cell.ciHigh != null
                                  ? `${formatPercent(cell.ciLow)}–${formatPercent(cell.ciHigh)}`
                                  : "CI N/A"}
                              </span>
                              <span className="font-mono text-[9px] tabular-nums text-muted-foreground">
                                {cell.successCount}/{cell.trialCount}
                              </span>
                            </div>
                          ) : cell.status === "unclaimed" ? (
                            <span
                              className="inline-flex flex-col rounded-sm border border-dashed border-warn/60 px-1.5 py-0.5 text-[9px] leading-tight text-muted-foreground"
                              style={{ backgroundImage: UNCLAIMED_HATCH }}
                            >
                              <span className="font-mono uppercase tracking-wider">unclaimed</span>
                              {cell.requiredCap ? (
                                <span className="whitespace-normal">
                                  {CAPABILITY_LABELS[cell.requiredCap]}
                                </span>
                              ) : null}
                            </span>
                          ) : (
                            <NaCell />
                          )}
                        </TableCell>
                      );
                    })}
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>

          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 px-5 pt-3 text-[10px] text-muted-foreground">
            <span className="inline-flex items-center gap-1.5">
              <span
                className="inline-block size-3 rounded-[2px]"
                style={{
                  backgroundColor: "color-mix(in oklch, var(--vdap) 45%, transparent)",
                }}
              />
              measured (shading scales with rate)
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span
                className="inline-block size-3 rounded-[2px] border border-dashed border-warn/60"
                style={{ backgroundImage: UNCLAIMED_HATCH }}
              />
              capability unclaimed (out of scope; not a pass)
            </span>
            <span className="inline-flex items-center gap-1.5">
              <NaCell className="px-1 py-0" />
              N/A (no recorded trials; not a pass)
            </span>
          </div>

          <div className="px-5 py-4">
            <div className="mb-2 flex flex-wrap items-center gap-x-4 gap-y-1">
              <h4 className="text-xs font-medium tracking-tight text-foreground">
                Per-class detection by system
              </h4>
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                {chart.series.map((series) => (
                  <span
                    key={series.key}
                    className="inline-flex items-center gap-1.5 text-[10px] text-muted-foreground"
                  >
                    <SystemSwatch color={colorForSystem(colors, series.system)} />
                    <span className="font-mono">{series.system}</span>
                  </span>
                ))}
              </div>
            </div>
            {chartRows.length === 0 || chart.measuredClassCount === 0 ? (
              <ChartEmpty>
                No measured attack-class detection values are available to plot.
              </ChartEmpty>
            ) : (
              <div className="overflow-x-auto">
                <ChartContainer
                  config={chartConfig}
                  className="h-[280px] w-full min-w-[680px]"
                  role="img"
                  aria-label="Grouped bar chart of measured detection rates by attack class for each system. Exact values and confidence intervals are in the heatmap table above."
                >
                  <BarChart
                    data={chartRows}
                    margin={{ top: 8, right: 12, left: -8, bottom: 42 }}
                  >
                    <CartesianGrid vertical={false} strokeDasharray="3 3" />
                    <XAxis
                      dataKey="label"
                      tickLine={false}
                      axisLine={false}
                      interval={0}
                      height={52}
                      angle={-24}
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
                      content={
                        <DetectionTooltip
                          heatmap={heatmap}
                          series={chart.series}
                          classes={heatmap.classes}
                          colors={colors}
                        />
                      }
                    />
                    {chart.series.map((series) => (
                      <Bar
                        key={series.key}
                        dataKey={series.key}
                        name={series.system}
                        fill={`var(--color-${series.key})`}
                        radius={[2, 2, 0, 0]}
                        isAnimationActive={!reducedMotion}
                        animationDuration={reducedMotion ? 0 : 400}
                      />
                    ))}
                  </BarChart>
                </ChartContainer>
              </div>
            )}
          </div>
        </>
      )}
    </ResultsChartFrame>
  );
}
