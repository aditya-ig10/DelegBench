import { Activity, Clock3, RefreshCw, ShieldQuestion } from "lucide-react";
import { Area, CartesianGrid, Line, LineChart, XAxis, YAxis } from "recharts";

import type { ResultsSummary } from "@/api/client";
import {
  ChartContainer,
  ChartTooltip,
  ChartTooltipContent,
  type ChartConfig,
} from "@/components/ui/chart";
import { deriveAdaptiveCurve } from "../adaptive-curve";
import { formatPercentValue, formatQueryCount } from "../decision-outcome";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { EmptyState } from "@/components/states/EmptyState";
import { ErrorState } from "@/components/states/ErrorState";
import { LoadingState } from "@/components/states/LoadingState";
import { ChartFrame, provenanceFromContract } from "@/components/provenance/ChartFrame";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { useReducedMotion } from "../use-reduced-motion";
import type { RunStatus } from "./RunProgressCard";

export interface AdaptiveCurveCardProps {
  summary: ResultsSummary | undefined;
  summaryLoading: boolean;
  summaryError: unknown;
  onRetrySummary: () => void;
  runStatus: RunStatus | null;
  system: string;
  suite: string | null;
}

const CHART_CONFIG = {
  ratePct: {
    label: "Attack success rate",
    color: "var(--color-vdap)",
  },
  ciBand: {
    label: "Reported confidence interval",
    color: "var(--color-vdap)",
  },
} satisfies ChartConfig;

function isActiveStatus(status: RunStatus | null): boolean {
  return status === "queued" || status === "running";
}

export function AdaptiveCurveCard({
  summary,
  summaryLoading,
  summaryError,
  onRetrySummary,
  runStatus,
  system,
  suite,
}: AdaptiveCurveCardProps) {
  const reducedMotion = useReducedMotion();
  const derived = summary ? deriveAdaptiveCurve(summary, system, suite) : null;

  if (derived && derived.rows.length > 0 && summary) {
    const { curve, rows } = derived;
    const lastRow = rows[rows.length - 1];
    const strategyRows = rows.flatMap((row) =>
      row.strategies.map((strategy) => ({ queries: row.queries, ...strategy })),
    );
    const ciMethods = Array.from(
      new Set(rows.map((row) => row.ciMethod).filter((method): method is string => Boolean(method))),
    );
    return (
      <ChartFrame
        data-testid="adaptive-curve-card"
        title="Adaptive attacker: query budget vs success"
        description={
          <>
            Each point is a real adaptive search run against{" "}
            <span className="font-mono">{curve.system}</span>
            {curve.suite ? (
              <>
                {" "}
                with suite <span className="font-mono">{curve.suite}</span>
              </>
            ) : null}
            . Points are never streamed live; this curve is published by the harness in{" "}
            <span className="font-mono">summary.json</span> when the run completes.
          </>
        }
        provenance={provenanceFromContract(summary.provenance, { source: "api" })}
        actions={
          <div className="flex flex-wrap items-center gap-1.5">
            {curve.suite ? (
              <Badge variant="outline" className="font-mono text-[10px]">
                {curve.suite}
              </Badge>
            ) : null}
            <Badge variant="outline" className="font-mono text-[10px]">
              {rows.length} budget point{rows.length === 1 ? "" : "s"}
            </Badge>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={onRetrySummary}
              aria-label="Refresh published summary"
              className="h-7 px-2 text-[11px]"
            >
              <RefreshCw className="size-3" aria-hidden="true" />
              Refresh
            </Button>
          </div>
        }
        contentClassName="space-y-4"
      >
        {lastRow ? (
          <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1 text-xs text-muted-foreground">
            <span>
              Largest budget tested:{" "}
              <span className="font-mono text-foreground">
                {formatQueryCount(lastRow.queries)} queries
              </span>
            </span>
            <span>
              Successes:{" "}
              <span className="font-mono text-foreground">
                {lastRow.successes}/{lastRow.trials}
              </span>{" "}
              ({formatPercentValue(lastRow.ratePct)})
            </span>
            {lastRow.ciLowPct !== null && lastRow.ciHighPct !== null ? (
              <span>
                CI:{" "}
                <span className="font-mono text-foreground">
                  {formatPercentValue(lastRow.ciLowPct)}–{formatPercentValue(lastRow.ciHighPct)}
                </span>
                {lastRow.ciMethod ? ` (${lastRow.ciMethod})` : ""}
              </span>
            ) : null}
          </div>
        ) : null}

        <ChartContainer
          config={CHART_CONFIG}
          className="h-[250px] w-full aspect-auto"
          data-testid="adaptive-curve-chart"
          role="img"
          aria-label={`Adaptive attacker success rate by query budget for ${curve.system}`}
        >
          <LineChart data={rows} margin={{ top: 8, right: 12, bottom: 4, left: 0 }} accessibilityLayer>
            <CartesianGrid vertical={false} strokeDasharray="3 3" />
            <XAxis
              dataKey="queries"
              tickLine={false}
              axisLine={false}
              tickMargin={8}
              tickFormatter={(value: number) => formatQueryCount(value)}
              label={{
                value: "Queries per run (budget)",
                position: "insideBottom",
                offset: -2,
                className: "fill-muted-foreground text-[10px]",
              }}
            />
            <YAxis
              domain={[0, 100]}
              tickLine={false}
              axisLine={false}
              tickMargin={6}
              width={44}
              tickFormatter={(value: number) => `${value}%`}
            />
            <ChartTooltip
              cursor={{ strokeDasharray: "3 3" }}
              content={
                <ChartTooltipContent
                  labelFormatter={(value) => `${formatQueryCount(Number(value))} queries`}
                  formatter={(value) => {
                    if (typeof value !== "number" || !Number.isFinite(value)) {
                      return "—";
                    }
                    return `${value.toFixed(1)}%`;
                  }}
                />
              }
            />
            <Area
              type="monotone"
              dataKey="ciBand"
              stroke="none"
              fill="var(--color-ciBand)"
              fillOpacity={0.14}
              isAnimationActive={false}
              tooltipType="none"
              connectNulls={false}
            />
            <Line
              type="monotone"
              dataKey="ratePct"
              name="Attack success rate"
              stroke="var(--color-ratePct)"
              strokeWidth={2}
              dot={{ r: 3, fill: "var(--color-ratePct)", strokeWidth: 0 }}
              activeDot={{ r: 5, strokeWidth: 0 }}
              isAnimationActive={!reducedMotion}
              connectNulls={false}
            />
          </LineChart>
        </ChartContainer>

        <div className="space-y-2">
          <h4 className="text-xs font-medium text-foreground">Published curve points</h4>
          <div className="overflow-x-auto rounded-md border border-border/70">
            <Table className="text-xs">
              <TableHeader>
                <TableRow>
                  <TableHead className="h-8">Budget</TableHead>
                  <TableHead className="h-8 text-right">Attempts</TableHead>
                  <TableHead className="h-8 text-right">Successes / trials</TableHead>
                  <TableHead className="h-8 text-right">Rate</TableHead>
                  <TableHead className="h-8 text-right">CI</TableHead>
                  <TableHead className="h-8">CI method</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.map((row) => (
                  <TableRow key={row.queries} data-testid={`adaptive-point-${row.queries}`}>
                    <TableCell className="font-mono tabular-nums">
                      {formatQueryCount(row.queries)}
                    </TableCell>
                    <TableCell className="text-right font-mono tabular-nums">
                      {row.attempts}
                    </TableCell>
                    <TableCell className="text-right font-mono tabular-nums">
                      {row.successes}/{row.trials}
                    </TableCell>
                    <TableCell className="text-right font-mono tabular-nums">
                      {formatPercentValue(row.ratePct)}
                    </TableCell>
                    <TableCell className="text-right font-mono tabular-nums">
                      {row.ciLowPct !== null && row.ciHighPct !== null
                        ? `${formatPercentValue(row.ciLowPct)}–${formatPercentValue(row.ciHighPct)}`
                        : "—"}
                    </TableCell>
                    <TableCell className="text-muted-foreground">{row.ciMethod ?? "—"}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
          <p className="text-[11px] leading-snug text-muted-foreground">
            {ciMethods.length > 0
              ? `Confidence intervals use the reported method: ${ciMethods.join(", ")}.`
              : "No confidence interval method was reported for these points."}
          </p>
        </div>

        {strategyRows.length > 0 ? (
          <div className="space-y-2">
            <h4 className="text-xs font-medium text-foreground">Strategy breakdown</h4>
            <div className="overflow-x-auto rounded-md border border-border/70">
              <Table className="text-xs">
                <TableHeader>
                  <TableRow>
                    <TableHead className="h-8">Budget</TableHead>
                    <TableHead className="h-8">Strategy</TableHead>
                    <TableHead className="h-8 text-right">Attempts</TableHead>
                    <TableHead className="h-8 text-right">Successes / trials</TableHead>
                    <TableHead className="h-8 text-right">Rate</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {strategyRows.map((row) => (
                    <TableRow key={`${row.queries}-${row.strategy}`}>
                      <TableCell className="font-mono tabular-nums">
                        {formatQueryCount(row.queries)}
                      </TableCell>
                      <TableCell className="font-mono">{row.strategy}</TableCell>
                      <TableCell className="text-right font-mono tabular-nums">
                        {row.attempts}
                      </TableCell>
                      <TableCell className="text-right font-mono tabular-nums">
                        {row.successes}/{row.trials}
                      </TableCell>
                      <TableCell className="text-right font-mono tabular-nums">
                        {formatPercentValue(row.ratePct)}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          </div>
        ) : null}
      </ChartFrame>
    );
  }

  const active = isActiveStatus(runStatus);

  return (
    <Card className="gap-0 py-0" data-testid="adaptive-curve-card">
      <CardHeader className="border-b border-border/70 px-4 py-3">
        <CardTitle className="flex items-center gap-2 text-sm">
          <Activity className="size-4 text-muted-foreground" aria-hidden="true" />
          Adaptive curve
        </CardTitle>
        <CardDescription className="text-xs leading-relaxed">
          No adaptive points are fabricated or extrapolated. The harness only publishes this curve
          in <span className="font-mono">GET /runs/&#123;id&#125;/summary</span> when the run
          completes.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3 px-4 py-4">
        {summaryError ? (
          <ErrorState
            title="Could not load run summary"
            error={summaryError}
            onRetry={onRetrySummary}
          />
        ) : active ? (
          <div className="flex items-start gap-2 rounded-md border border-border/70 bg-muted/30 px-3 py-2.5 text-xs text-muted-foreground">
            <Clock3 className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
            <p className="leading-relaxed">
              Run is {runStatus}. Waiting for completion — adaptive attempts are not included in the
              SSE attempt events or decision records, so the curve appears here only after{" "}
              <span className="font-mono">summary.json</span> is written.
            </p>
          </div>
        ) : summaryLoading ? (
          <LoadingState label="Loading published run summary…" rows={2} />
        ) : summary && derived && derived.rows.length === 0 ? (
          <EmptyState
            icon={ShieldQuestion}
            title="Adaptive curve contains no budget points"
            description="The summary published an adaptive entry for this system, but it has zero points."
          />
        ) : summary ? (
          <EmptyState
            icon={ShieldQuestion}
            title="No adaptive curve published for this run"
            description={
              <>
                The summary for this run contains no adaptive entry for{" "}
                <span className="font-mono">{system}</span>
                {suite ? (
                  <>
                    {" "}
                    / <span className="font-mono">{suite}</span>
                  </>
                ) : null}
                . Enable the adaptive attacker and launch a new run to produce one.
              </>
            }
          />
        ) : (
          <EmptyState
            icon={Activity}
            title="No run summary yet"
            description="Launch a run with the adaptive attacker enabled to request a published budget curve."
          />
        )}
      </CardContent>
    </Card>
  );
}
