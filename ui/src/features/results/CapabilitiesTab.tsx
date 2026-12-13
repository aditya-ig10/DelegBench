import { Check, Minus } from "lucide-react";
import { useMemo, useState } from "react";
import { CartesianGrid, Cell, LabelList, Scatter, ScatterChart, XAxis, YAxis } from "recharts";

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
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { ChartEmpty, SystemSwatch } from "@/features/results/ResultsBits";
import { ResultsChartFrame } from "@/features/results/ResultsChartFrame";
import {
  CAPABILITY_LABELS,
  DEFAULT_RESULTS_VIEW_META,
  SECURITY_SCORE_DESCRIPTION,
  SECURITY_SCORE_FORMULA,
  buildCapabilityMatrix,
  buildParetoModel,
  buildSystemColors,
  colorForSystem,
  formatCount,
  formatNs,
  formatPercent,
  suiteFamilyLabel,
  type ParetoModel,
  type ParetoPoint,
  type ResultsViewMeta,
} from "@/features/results/model";
import { useReducedMotion } from "@/features/results/useReducedMotion";

interface ParetoChartPoint {
  system: string;
  score: number;
  detectionInScopeRate: number;
  falseDenialRate: number;
  latencyMs: number;
  p99Ns: number;
  suite: string;
  depth: number;
}

interface ParetoTooltipProps {
  active?: boolean;
  payload?: Array<{ payload?: ParetoChartPoint }>;
}

function ParetoTooltip({ active, payload }: ParetoTooltipProps) {
  const point = payload?.[0]?.payload;
  if (!active || !point) {
    return null;
  }
  return (
    <div className="min-w-56 rounded-md border border-border bg-popover px-3 py-2 text-xs text-popover-foreground shadow-md">
      <p className="mb-1 font-mono font-medium text-foreground">{point.system}</p>
      <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 font-mono text-[10px] tabular-nums">
        <dt className="text-muted-foreground">security score</dt>
        <dd className="text-right text-foreground">{formatPercent(point.score)}</dd>
        <dt className="text-muted-foreground">detection in-scope</dt>
        <dd className="text-right text-foreground">{formatPercent(point.detectionInScopeRate)}</dd>
        <dt className="text-muted-foreground">false denial</dt>
        <dd className="text-right text-foreground">{formatPercent(point.falseDenialRate)}</dd>
        <dt className="text-muted-foreground">p99 latency</dt>
        <dd className="text-right text-foreground">{formatNs(point.p99Ns)}</dd>
        <dt className="text-muted-foreground">suite / depth</dt>
        <dd className="text-right text-foreground">
          {point.suite} · {point.depth}
        </dd>
      </dl>
    </div>
  );
}

function CapabilityMatrix({
  summary,
  meta,
}: {
  summary: ResultsSummary;
  meta: ResultsViewMeta;
}) {
  const matrix = useMemo(() => buildCapabilityMatrix(summary), [summary]);
  const hasRows = matrix.rows.length > 0;
  const baseName = `delegbench-${summary.provenance.run_id.replace(/[^A-Za-z0-9._-]+/g, "_")}`;

  return (
    <ResultsChartFrame
      title="Capability matrix"
      description="Capabilities each system claims, read directly from the run summary. A check means the capability is claimed; a minus means it is not claimed. The matrix is descriptive only and is not a score."
      provenance={summary.provenance}
      source={meta.source}
      filename={`${baseName}-capabilities`}
      exportable={false}
    >
      {!hasRows ? (
        <ChartEmpty>No systems are present in this summary.</ChartEmpty>
      ) : (
        <div className="overflow-x-auto rounded-md border border-border/70">
          <Table data-testid="capability-matrix">
            <TableHeader className="bg-muted/30">
              <TableRow className="hover:bg-transparent">
                <TableHead className="h-8 text-[10px] uppercase tracking-wider">System</TableHead>
                {matrix.capabilities.map((capability) => (
                  <TableHead
                    key={capability}
                    scope="col"
                    className="h-auto max-w-32 min-w-24 px-2 py-1.5 align-bottom text-[10px] leading-tight font-medium tracking-tight whitespace-normal text-muted-foreground normal-case"
                  >
                    <span className="block">{CAPABILITY_LABELS[capability]}</span>
                    <span className="mt-0.5 block font-mono text-[9px] text-muted-foreground">
                      {capability}
                    </span>
                  </TableHead>
                ))}
                <TableHead className="h-8 text-right text-[10px] whitespace-nowrap uppercase tracking-wider">
                  Claimed
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {matrix.rows.map((row) => (
                <TableRow key={row.system}>
                  <TableCell className="py-2 align-top">
                    <span className="font-mono text-xs font-medium text-foreground">
                      {row.system}
                    </span>
                    <span className="mt-0.5 block font-mono text-[10px] text-muted-foreground">
                      {row.version}
                      {row.reimplementation ? " · reimplementation" : ""}
                    </span>
                  </TableCell>
                  {matrix.capabilities.map((capability) => {
                    const claimed = row.claimed[capability];
                    return (
                      <TableCell key={capability} className="px-2 py-2 text-center align-middle">
                        <span
                          className="inline-flex size-6 items-center justify-center rounded-sm border"
                          style={{
                            borderColor: claimed
                              ? "color-mix(in oklch, var(--allow) 45%, transparent)"
                              : "var(--border)",
                            backgroundColor: claimed
                              ? "color-mix(in oklch, var(--allow) 12%, transparent)"
                              : "transparent",
                          }}
                          title={`${row.system} ${claimed ? "claims" : "does not claim"} ${CAPABILITY_LABELS[capability]}`}
                        >
                          {claimed ? (
                            <Check
                              className="size-3.5"
                              style={{ color: "var(--allow)" }}
                              aria-hidden="true"
                            />
                          ) : (
                            <Minus
                              className="size-3.5 text-muted-foreground"
                              aria-hidden="true"
                            />
                          )}
                          <span className="sr-only">
                            {claimed ? "claimed" : "not claimed"}
                          </span>
                        </span>
                      </TableCell>
                    );
                  })}
                  <TableCell className="py-2 text-right font-mono text-xs tabular-nums text-foreground">
                    {row.claimedCount}/{matrix.capabilities.length}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
      <p className="mt-2 text-[10px] leading-relaxed text-muted-foreground">
        Claimed capabilities are used to define in-scope detection on the Detection tab: an attack
        class is in scope only when the system claims its required defense capability.{" "}
        {meta.seedFiltered
          ? "Capability claims come from the run summary and are not seed-dependent."
          : null}
      </p>
    </ResultsChartFrame>
  );
}

function ParetoSection({
  summary,
  meta,
}: {
  summary: ResultsSummary;
  meta: ResultsViewMeta;
}) {
  const reducedMotion = useReducedMotion();
  const [requestedSuite, setRequestedSuite] = useState<string | null>(null);
  const model: ParetoModel = useMemo(
    () => buildParetoModel(summary, requestedSuite),
    [summary, requestedSuite],
  );
  const colors = useMemo(() => buildSystemColors(summary), [summary]);
  const baseName = `delegbench-${summary.provenance.run_id.replace(/[^A-Za-z0-9._-]+/g, "_")}`;

  const chartConfig = useMemo<ChartConfig>(() => {
    const config: ChartConfig = { latencyMs: { label: "p99 latency" } };
    for (const point of model.points) {
      config[point.system] = {
        label: point.system,
        color: colorForSystem(colors, point.system),
      };
    }
    return config;
  }, [model.points, colors]);

  const chartPoints = useMemo<ParetoChartPoint[]>(
    () =>
      model.points.map((point: ParetoPoint) => ({
        system: point.system,
        score: point.score,
        detectionInScopeRate: point.detectionInScopeRate,
        falseDenialRate: point.falseDenialRate,
        latencyMs: point.latencyMs,
        p99Ns: point.p99Ns,
        suite: point.suite,
        depth: point.depth,
      })),
    [model.points],
  );

  const hasPoints = model.points.length > 0;
  const suiteLabel = model.selectedSuite
    ? `${model.selectedSuite} (${suiteFamilyLabel(model.selectedSuite)})`
    : "no suite";

  const suiteSelect =
    model.suites.length > 0 ? (
      <div className="flex items-center gap-2">
        <label
          htmlFor="pareto-suite-select"
          className="text-[10px] uppercase tracking-wider text-muted-foreground"
        >
          Suite
        </label>
        <Select
          value={model.selectedSuite ?? undefined}
          onValueChange={(value) => setRequestedSuite(value)}
        >
          <SelectTrigger
            id="pareto-suite-select"
            className="h-8 w-52 font-mono text-xs"
            aria-label="Pareto latency suite"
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
    ) : null;

  return (
    <ResultsChartFrame
      title={`Security vs latency${model.selectedSuite ? ` · ${suiteLabel}` : ""}${
        model.depth != null ? ` · depth ${model.depth}` : ""
      }`}
      description={
        <>
          <span className="block font-medium text-foreground/90">
            {SECURITY_SCORE_FORMULA}
          </span>
          {SECURITY_SCORE_DESCRIPTION} Latency is the recorded p99 at depth{" "}
          {model.depth ?? "N/A"} for {suiteLabel}. Only systems with both a finite score and a
          recorded latency point are plotted; excluded systems are listed below, never imputed.
        </>
      }
      provenance={summary.provenance}
      source={meta.source}
      filename={`${baseName}-pareto-${model.selectedSuite ?? "suite"}`}
      exportable={hasPoints}
      actions={suiteSelect}
    >
      {!hasPoints ? (
        <ChartEmpty>
          No system has both a finite security score and a recorded {suiteLabel} p99 latency point
          {model.depth != null ? ` at depth ${model.depth}` : ""}, so no Pareto points are plotted.
        </ChartEmpty>
      ) : (
        <>
          <div className="mb-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-[10px] text-muted-foreground">
            {model.points.map((point) => (
              <span key={point.system} className="inline-flex items-center gap-1.5">
                <SystemSwatch color={colorForSystem(colors, point.system)} />
                <span className="font-mono">{point.system}</span>
              </span>
            ))}
          </div>
          <ChartContainer
            config={chartConfig}
            className="h-[320px] w-full"
            role="img"
            aria-label="Scatter chart of derived security score against recorded p99 latency at the selected depth and suite. Exact values are in the tooltip and the accompanying table."
            data-testid="pareto-scatter"
          >
            <ScatterChart margin={{ top: 16, right: 24, left: 6, bottom: 16 }}>
              <CartesianGrid strokeDasharray="3 3" />
              <XAxis
                type="number"
                dataKey="score"
                domain={[0, 1]}
                ticks={[0, 0.25, 0.5, 0.75, 1]}
                tickFormatter={(value: number) => `${Math.round(value * 100)}%`}
                tickLine={false}
                axisLine={false}
                tick={{ fontSize: 10 }}
                label={{
                  value: "security score",
                  position: "insideBottom",
                  offset: -10,
                  fontSize: 10,
                  fill: "var(--muted-foreground)",
                }}
              />
              <YAxis
                type="number"
                dataKey="latencyMs"
                tickFormatter={(value: number) => formatNs(value * 1_000_000)}
                tickLine={false}
                axisLine={false}
                width={68}
                tick={{ fontSize: 10 }}
                label={{
                  value: "p99 latency (lower is better)",
                  angle: -90,
                  position: "insideLeft",
                  fontSize: 10,
                  fill: "var(--muted-foreground)",
                }}
              />
              <ChartTooltip
                cursor={{ strokeDasharray: "3 3" }}
                content={<ParetoTooltip />}
              />
              <Scatter
                name="Systems"
                data={chartPoints}
                isAnimationActive={!reducedMotion}
                animationDuration={reducedMotion ? 0 : 400}
              >
                {chartPoints.map((point) => (
                  <Cell
                    key={point.system}
                    fill={colorForSystem(colors, point.system)}
                    stroke="var(--background)"
                    strokeWidth={1}
                  />
                ))}
                <LabelList
                  dataKey="system"
                  position="top"
                  offset={8}
                  style={{ fontSize: 10, fill: "var(--foreground)" }}
                />
              </Scatter>
            </ScatterChart>
          </ChartContainer>
        </>
      )}

      <div className="mt-4 overflow-x-auto rounded-md border border-border/70">
        <Table data-testid="pareto-table">
          <TableHeader className="bg-muted/30">
            <TableRow className="hover:bg-transparent">
              <TableHead className="h-8 text-[10px] uppercase tracking-wider">System</TableHead>
              <TableHead className="h-8 text-right text-[10px] uppercase tracking-wider">
                Security score
              </TableHead>
              <TableHead className="h-8 text-right text-[10px] uppercase tracking-wider">
                Detection in-scope
              </TableHead>
              <TableHead className="h-8 text-right text-[10px] uppercase tracking-wider">
                False denial
              </TableHead>
              <TableHead className="h-8 text-right text-[10px] uppercase tracking-wider">
                p99 latency
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {model.points.map((point) => (
              <TableRow key={point.system}>
                <TableCell className="py-2">
                  <span className="flex items-center gap-1.5 font-mono text-xs text-foreground">
                    <SystemSwatch color={colorForSystem(colors, point.system)} />
                    {point.system}
                  </span>
                </TableCell>
                <TableCell className="py-2 text-right font-mono text-xs tabular-nums">
                  {formatPercent(point.score)}
                </TableCell>
                <TableCell className="py-2 text-right font-mono text-xs tabular-nums">
                  {formatPercent(point.detectionInScopeRate)}
                </TableCell>
                <TableCell className="py-2 text-right font-mono text-xs tabular-nums">
                  {formatPercent(point.falseDenialRate)}
                </TableCell>
                <TableCell className="py-2 text-right font-mono text-xs tabular-nums">
                  {formatNs(point.p99Ns)}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>

      {model.missing.length > 0 ? (
        <div className="mt-3 rounded-md border border-dashed border-border px-3 py-2">
          <p className="text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
            Excluded systems ({formatCount(model.missing.length)}) — not plotted
          </p>
          <ul className="mt-1 space-y-0.5">
            {model.missing.map((item) => (
              <li key={item.system} className="text-[11px] text-muted-foreground">
                <span className="font-mono text-foreground/90">{item.system}</span> —{" "}
                {item.reason}
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </ResultsChartFrame>
  );
}

export function CapabilitiesTab({
  summary,
  meta = DEFAULT_RESULTS_VIEW_META,
}: {
  summary: ResultsSummary;
  meta?: ResultsViewMeta;
}) {
  return (
    <div className="space-y-4">
      <CapabilityMatrix summary={summary} meta={meta} />
      <ParetoSection summary={summary} meta={meta} />
    </div>
  );
}
