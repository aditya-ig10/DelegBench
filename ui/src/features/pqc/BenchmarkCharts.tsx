import { useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Line,
  LineChart,
  XAxis,
  YAxis,
} from "recharts";

import {
  ChartContainer,
  ChartLegend,
  ChartLegendContent,
  ChartTooltip,
  ChartTooltipContent,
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
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { ChartFrame } from "@/components/provenance/ChartFrame";

import {
  benchmarkProvenance,
  formatBytes,
  formatBytesCompact,
  formatDurationNs,
  formatMs,
  formatRate,
  formatTimestamp,
  shortCommit,
} from "./format";
import type { KemBenchmark, PqcBenchmarkResult, TimingStats } from "./types";
import { usePrefersReducedMotion } from "./usePrefersReducedMotion";

// Color-blind-safe categorical palette (defined as CSS custom properties in index.css).
const SERIES_COLORS = [
  "var(--cat-1)",
  "var(--cat-2)",
  "var(--cat-3)",
  "var(--cat-4)",
  "var(--cat-5)",
  "var(--cat-6)",
  "var(--cat-7)",
  "var(--cat-8)",
];

const SIZE_CONFIG: ChartConfig = {
  pk_bytes: { label: "public key (pk)", color: "var(--chart-1)" },
  sk_bytes: { label: "secret key (sk)", color: "var(--chart-2)" },
  sig_bytes: { label: "signature (sig)", color: "var(--chart-3)" },
};

const TIMING_CONFIG: ChartConfig = {
  keygen: { label: "keygen", color: "var(--chart-1)" },
  sign: { label: "sign", color: "var(--chart-2)" },
  verify: { label: "verify", color: "var(--chart-3)" },
};

const KEM_TIMING_CONFIG: ChartConfig = {
  median: { label: "median", color: "var(--chart-1)" },
  p99: { label: "p99", color: "var(--chart-2)" },
};

function roundMs(valueNs: number): number {
  return Number((valueNs / 1_000_000).toFixed(4));
}

function formatAxisMs(value: number): string {
  return formatMs(value);
}

function TimingTable({ result }: { result: PqcBenchmarkResult }) {
  return (
    <div className="mt-4 max-h-72 overflow-auto rounded-md border border-border/70">
      <Table aria-label="PQC benchmark timings by suite">
        <TableHeader className="sticky top-0 z-10 bg-card">
          <TableRow className="hover:bg-transparent">
            <TableHead className="h-8 text-[10px] uppercase tracking-wider">Suite</TableHead>
            <TableHead className="h-8 text-right text-[10px] uppercase tracking-wider">
              keygen med
            </TableHead>
            <TableHead className="h-8 text-right text-[10px] uppercase tracking-wider">
              keygen p99
            </TableHead>
            <TableHead className="h-8 text-right text-[10px] uppercase tracking-wider">
              sign med
            </TableHead>
            <TableHead className="h-8 text-right text-[10px] uppercase tracking-wider">
              sign p99
            </TableHead>
            <TableHead className="h-8 text-right text-[10px] uppercase tracking-wider">
              verify med
            </TableHead>
            <TableHead className="h-8 text-right text-[10px] uppercase tracking-wider">
              verify p99
            </TableHead>
            <TableHead className="h-8 text-right text-[10px] uppercase tracking-wider">
              verifies/s
            </TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {result.suites.map((suite) => (
            <TableRow key={suite.suite_id}>
              <TableCell className="py-2 font-mono text-[11px]">{suite.suite_id}</TableCell>
              <TableCell className="py-2 text-right font-mono text-[11px] tabular-nums">
                {formatDurationNs(suite.timings.keygen.median_ns)}
              </TableCell>
              <TableCell className="py-2 text-right font-mono text-[11px] tabular-nums">
                {formatDurationNs(suite.timings.keygen.p99_ns)}
              </TableCell>
              <TableCell className="py-2 text-right font-mono text-[11px] tabular-nums">
                {formatDurationNs(suite.timings.sign.median_ns)}
              </TableCell>
              <TableCell className="py-2 text-right font-mono text-[11px] tabular-nums">
                {formatDurationNs(suite.timings.sign.p99_ns)}
              </TableCell>
              <TableCell className="py-2 text-right font-mono text-[11px] tabular-nums">
                {formatDurationNs(suite.timings.verify.median_ns)}
              </TableCell>
              <TableCell className="py-2 text-right font-mono text-[11px] tabular-nums">
                {formatDurationNs(suite.timings.verify.p99_ns)}
              </TableCell>
              <TableCell className="py-2 text-right font-mono text-[11px] tabular-nums">
                {formatRate(suite.verifications_per_second)}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}

function SizeTable({ result }: { result: PqcBenchmarkResult }) {
  return (
    <div className="mt-4 overflow-x-auto rounded-md border border-border/70">
      <Table aria-label="PQC benchmark key and signature sizes by suite">
        <TableHeader>
          <TableRow className="hover:bg-transparent">
            <TableHead className="h-8 text-[10px] uppercase tracking-wider">Suite</TableHead>
            <TableHead className="h-8 text-right text-[10px] uppercase tracking-wider">pk</TableHead>
            <TableHead className="h-8 text-right text-[10px] uppercase tracking-wider">sk</TableHead>
            <TableHead className="h-8 text-right text-[10px] uppercase tracking-wider">
              signature
            </TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {result.suites.map((suite) => (
            <TableRow key={suite.suite_id}>
              <TableCell className="py-2 font-mono text-[11px]">{suite.suite_id}</TableCell>
              <TableCell className="py-2 text-right font-mono text-[11px] tabular-nums">
                {formatBytes(suite.sizes.pk_bytes)}
              </TableCell>
              <TableCell className="py-2 text-right font-mono text-[11px] tabular-nums">
                {formatBytes(suite.sizes.sk_bytes)}
              </TableCell>
              <TableCell className="py-2 text-right font-mono text-[11px] tabular-nums">
                {formatBytes(suite.sizes.sig_bytes)}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}

function DepthTable({ result }: { result: PqcBenchmarkResult }) {
  return (
    <details className="mt-4 rounded-md border border-border/70">
      <summary className="cursor-pointer px-3 py-2 text-xs text-muted-foreground hover:text-foreground">
        Show depth measurements table ({result.suites.length} suites)
      </summary>
      <div className="max-h-72 overflow-auto border-t border-border/70">
        <Table aria-label="PQC benchmark token growth by chain depth">
          <TableHeader className="sticky top-0 z-10 bg-card">
            <TableRow className="hover:bg-transparent">
              <TableHead className="h-8 text-[10px] uppercase tracking-wider">Suite</TableHead>
              <TableHead className="h-8 text-right text-[10px] uppercase tracking-wider">
                depth
              </TableHead>
              <TableHead className="h-8 text-right text-[10px] uppercase tracking-wider">
                token bytes
              </TableHead>
              <TableHead className="h-8 text-right text-[10px] uppercase tracking-wider">
                per-hop delta
              </TableHead>
              <TableHead className="h-8 text-right text-[10px] uppercase tracking-wider">
                verify p50
              </TableHead>
              <TableHead className="h-8 text-right text-[10px] uppercase tracking-wider">
                verify p99
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {result.suites.flatMap((suite) =>
              (suite.token_growth_by_depth ?? []).map((measurement) => (
                <TableRow key={`${suite.suite_id}-${measurement.depth}`}>
                  <TableCell className="py-1.5 font-mono text-[11px]">{suite.suite_id}</TableCell>
                  <TableCell className="py-1.5 text-right font-mono text-[11px] tabular-nums">
                    {measurement.depth}
                  </TableCell>
                  <TableCell className="py-1.5 text-right font-mono text-[11px] tabular-nums">
                    {formatBytes(measurement.token_bytes)}
                  </TableCell>
                  <TableCell className="py-1.5 text-right font-mono text-[11px] tabular-nums">
                    {formatBytes(measurement.per_hop_delta_bytes)}
                  </TableCell>
                  <TableCell className="py-1.5 text-right font-mono text-[11px] tabular-nums">
                    {formatDurationNs(measurement.verify_p50_ns)}
                  </TableCell>
                  <TableCell className="py-1.5 text-right font-mono text-[11px] tabular-nums">
                    {formatDurationNs(measurement.verify_p99_ns)}
                  </TableCell>
                </TableRow>
              )),
            )}
          </TableBody>
        </Table>
      </div>
    </details>
  );
}

function DepthCharts({ result }: { result: PqcBenchmarkResult }) {
  const reducedMotion = usePrefersReducedMotion();
  const suiteSeries = result.suites.map((suite, index) => ({
    key: `s${index}`,
    suiteId: suite.suite_id,
    color: SERIES_COLORS[index % SERIES_COLORS.length]!,
    measurements: suite.token_growth_by_depth ?? [],
  }));
  const depths = Array.from(
    new Set(suiteSeries.flatMap((series) => series.measurements.map((m) => m.depth))),
  ).sort((a, b) => a - b);

  const growthRows = depths.map((depth) => {
    const row: Record<string, number | null> = { depth };
    suiteSeries.forEach((series, index) => {
      const measurement = series.measurements.find((m) => m.depth === depth);
      row[`s${index}`] = measurement ? measurement.token_bytes : null;
    });
    return row;
  });

  const deltaRows = depths.map((depth) => {
    const row: Record<string, number | null> = { depth };
    suiteSeries.forEach((series, index) => {
      const measurement = series.measurements.find((m) => m.depth === depth);
      row[`s${index}`] = measurement?.per_hop_delta_bytes ?? null;
    });
    return row;
  });

  const hasGrowth = depths.length > 0;
  const hasDelta = deltaRows.some((row) =>
    suiteSeries.some((series) => typeof row[series.key] === "number"),
  );

  const growthConfig: ChartConfig = Object.fromEntries(
    suiteSeries.map((series) => [
      series.key,
      { label: series.suiteId, color: series.color },
    ]),
  );
  const deltaConfig: ChartConfig = Object.fromEntries(
    suiteSeries.map((series) => [
      series.key,
      { label: series.suiteId, color: series.color },
    ]),
  );

  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <ChartFrame
        title="Token growth by chain depth"
        description="Token bytes returned by POST /pqc/benchmark for each suite and depth, with the per-hop delta in the table."
        provenance={benchmarkProvenance(result, "token growth")}
      >
        {hasGrowth ? (
          <>
            <ChartContainer config={growthConfig} className="h-[300px] w-full">
              <LineChart
                data={growthRows}
                accessibilityLayer
                margin={{ top: 8, right: 16, bottom: 4, left: 4 }}
              >
                <CartesianGrid vertical={false} />
                <XAxis
                  dataKey="depth"
                  tickLine={false}
                  axisLine={false}
                  tickMargin={8}
                  tickFormatter={(value) => `depth ${String(value)}`}
                />
                <YAxis
                  tickLine={false}
                  axisLine={false}
                  width={64}
                  tickFormatter={(value) => formatBytesCompact(Number(value))}
                />
                <ChartTooltip content={<ChartTooltipContent />} />
                <ChartLegend content={<ChartLegendContent />} />
                {suiteSeries.map((series) => (
                  <Line
                    key={series.key}
                    type="monotone"
                    dataKey={series.key}
                    name={series.suiteId}
                    stroke={`var(--color-${series.key})`}
                    strokeWidth={2}
                    dot={false}
                    connectNulls
                    isAnimationActive={!reducedMotion}
                  />
                ))}
              </LineChart>
            </ChartContainer>
            <DepthTable result={result} />
          </>
        ) : (
          <p className="py-6 text-sm text-muted-foreground">
            The returned benchmark result contains no token-growth measurements.
          </p>
        )}
      </ChartFrame>

      <ChartFrame
        title="Per-hop token delta by depth"
        description="per_hop_delta_bytes from the returned depth measurements; a flat line is constant per-hop growth."
        provenance={benchmarkProvenance(result, "per-hop delta")}
      >
        {hasGrowth && hasDelta ? (
          <>
            <ChartContainer config={deltaConfig} className="h-[300px] w-full">
              <LineChart
                data={deltaRows}
                accessibilityLayer
                margin={{ top: 8, right: 16, bottom: 4, left: 4 }}
              >
                <CartesianGrid vertical={false} />
                <XAxis
                  dataKey="depth"
                  tickLine={false}
                  axisLine={false}
                  tickMargin={8}
                  tickFormatter={(value) => `depth ${String(value)}`}
                />
                <YAxis
                  tickLine={false}
                  axisLine={false}
                  width={64}
                  tickFormatter={(value) => formatBytesCompact(Number(value))}
                />
                <ChartTooltip content={<ChartTooltipContent />} />
                <ChartLegend content={<ChartLegendContent />} />
                {suiteSeries.map((series) => (
                  <Line
                    key={series.key}
                    type="monotone"
                    dataKey={series.key}
                    name={`${series.suiteId} Δ`}
                    stroke={`var(--color-${series.key})`}
                    strokeWidth={2}
                    strokeDasharray="4 3"
                    dot={false}
                    connectNulls
                    isAnimationActive={!reducedMotion}
                  />
                ))}
              </LineChart>
            </ChartContainer>
            <p className="mt-3 text-[11px] leading-relaxed text-muted-foreground">
              Dashed lines show per-hop delta bytes for the same suites. Exact values appear in the
              depth table beside this chart.
            </p>
          </>
        ) : (
          <p className="py-6 text-sm text-muted-foreground">
            The returned benchmark result has no per-hop delta measurements.
          </p>
        )}
      </ChartFrame>
    </div>
  );
}

function KemBenchmarkView({
  kem,
  result,
}: {
  kem: KemBenchmark;
  result: PqcBenchmarkResult;
}) {
  const reducedMotion = usePrefersReducedMotion();
  const ops: { key: string; label: string; stats: TimingStats }[] = [
    { key: "encapsulate", label: "encapsulate", stats: kem.encapsulate },
    { key: "decapsulate", label: "decapsulate", stats: kem.decapsulate },
  ];
  if (kem.seal) {
    ops.push({ key: "seal", label: "seal", stats: kem.seal });
  }
  if (kem.open) {
    ops.push({ key: "open", label: "open", stats: kem.open });
  }
  const timingData = ops.map((op) => ({
    op: op.label,
    median: roundMs(op.stats.median_ns),
    p99: roundMs(op.stats.p99_ns),
  }));

  return (
    <ChartFrame
      title={`KEM transport · ${kem.name}`}
      description={`Hybrid KEM benchmark returned in result.kem (${kem.components.join(" + ")}). Sizes from kem.sizes and timings in milliseconds converted from ns.`}
      provenance={benchmarkProvenance(result, "KEM transport")}
    >
      <div className="grid gap-3 sm:grid-cols-3">
        <div className="rounded-md border border-border/70 bg-muted/20 px-3 py-2">
          <p className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
            public key
          </p>
          <p className="font-mono text-sm tabular-nums">{formatBytes(kem.sizes.pk_bytes)}</p>
        </div>
        <div className="rounded-md border border-border/70 bg-muted/20 px-3 py-2">
          <p className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
            ciphertext
          </p>
          <p className="font-mono text-sm tabular-nums">
            {formatBytes(kem.sizes.ciphertext_bytes)}
          </p>
        </div>
        <div className="rounded-md border border-border/70 bg-muted/20 px-3 py-2">
          <p className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
            shared secret
          </p>
          <p className="font-mono text-sm tabular-nums">
            {formatBytes(kem.sizes.shared_secret_bytes)}
          </p>
        </div>
      </div>

      <ChartContainer config={KEM_TIMING_CONFIG} className="mt-4 h-[220px] w-full">
        <BarChart
          data={timingData}
          layout="vertical"
          accessibilityLayer
          margin={{ top: 8, right: 24, bottom: 4, left: 8 }}
        >
          <CartesianGrid horizontal={false} />
          <XAxis
            type="number"
            tickLine={false}
            axisLine={false}
            tickMargin={8}
            tickFormatter={(value) => formatAxisMs(Number(value))}
          />
          <YAxis
            type="category"
            dataKey="op"
            tickLine={false}
            axisLine={false}
            width={88}
          />
          <ChartTooltip content={<ChartTooltipContent />} />
          <ChartLegend content={<ChartLegendContent />} />
          <Bar
            dataKey="median"
            fill="var(--color-median)"
            radius={[0, 3, 3, 0]}
            isAnimationActive={!reducedMotion}
          />
          <Bar
            dataKey="p99"
            fill="var(--color-p99)"
            radius={[0, 3, 3, 0]}
            isAnimationActive={!reducedMotion}
          />
        </BarChart>
      </ChartContainer>

      <div className="mt-4 overflow-x-auto rounded-md border border-border/70">
        <Table aria-label={`KEM benchmark timings for ${kem.name}`}>
          <TableHeader>
            <TableRow className="hover:bg-transparent">
              <TableHead className="h-8 text-[10px] uppercase tracking-wider">operation</TableHead>
              <TableHead className="h-8 text-right text-[10px] uppercase tracking-wider">
                median
              </TableHead>
              <TableHead className="h-8 text-right text-[10px] uppercase tracking-wider">p99</TableHead>
              <TableHead className="h-8 text-right text-[10px] uppercase tracking-wider">
                iterations
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {ops.map((op) => (
              <TableRow key={op.key}>
                <TableCell className="py-2 font-mono text-[11px]">{op.label}</TableCell>
                <TableCell className="py-2 text-right font-mono text-[11px] tabular-nums">
                  {formatDurationNs(op.stats.median_ns)}
                </TableCell>
                <TableCell className="py-2 text-right font-mono text-[11px] tabular-nums">
                  {formatDurationNs(op.stats.p99_ns)}
                </TableCell>
                <TableCell className="py-2 text-right font-mono text-[11px] tabular-nums">
                  {op.stats.iterations.toLocaleString("en-US")}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
    </ChartFrame>
  );
}

export function BenchmarkResultSummary({ result }: { result: PqcBenchmarkResult }) {
  const { env, request } = result;
  const hardware = env.hardware;
  return (
    <div className="rounded-lg border border-border/80 bg-card p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <h3 className="text-sm font-medium tracking-tight">Latest benchmark result</h3>
          <p className="font-mono text-[11px] text-muted-foreground">{result.benchmark_id}</p>
        </div>
        <span className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
          generated {formatTimestamp(result.generated_at)}
        </span>
      </div>
      <dl className="mt-3 grid gap-x-5 gap-y-2 text-[11px] sm:grid-cols-2 lg:grid-cols-4">
        <div>
          <dt className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
            profile
          </dt>
          <dd className="font-mono text-foreground">{request.profile}</dd>
        </div>
        <div>
          <dt className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
            iterations / warmup
          </dt>
          <dd className="font-mono tabular-nums text-foreground">
            {request.iterations.toLocaleString("en-US")} / {request.warmup.toLocaleString("en-US")}
          </dd>
        </div>
        <div>
          <dt className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
            max depth / seed
          </dt>
          <dd className="font-mono tabular-nums text-foreground">
            {request.max_depth} / {request.seed}
          </dd>
        </div>
        <div>
          <dt className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
            commit
          </dt>
          <dd className="font-mono text-foreground">{shortCommit(env.git_commit)}</dd>
        </div>
        <div>
          <dt className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
            pqc backend
          </dt>
          <dd className="font-mono text-foreground">
            {env.pqc_backend ?? "—"} · liboqs {env.liboqs_version ?? "—"}
          </dd>
        </div>
        <div>
          <dt className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
            env timestamp
          </dt>
          <dd className="font-mono text-foreground">{formatTimestamp(env.timestamp)}</dd>
        </div>
        <div className="sm:col-span-2">
          <dt className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
            host
          </dt>
          <dd className="font-mono text-foreground">
            {[hardware.cpu, hardware.platform, hardware.machine, `${env.os} ${env.os_release ?? ""}`]
              .filter(Boolean)
              .join(" · ") || "—"}
          </dd>
        </div>
      </dl>
      <p className="mt-3 text-[11px] leading-relaxed text-muted-foreground">
        Suites in this result: {result.suites.map((suite) => suite.suite_id).join(", ") || "—"}.
        Host-measured on this machine only.
      </p>
    </div>
  );
}

export function BenchmarkChartsView({ result }: { result: PqcBenchmarkResult }) {
  const [timingStat, setTimingStat] = useState<"p99" | "median">("p99");
  const reducedMotion = usePrefersReducedMotion();

  const sizeData = result.suites.map((suite) => ({
    suite_id: suite.suite_id,
    pk_bytes: suite.sizes.pk_bytes,
    sk_bytes: suite.sizes.sk_bytes,
    sig_bytes: suite.sizes.sig_bytes,
  }));
  const sizeHeight = Math.max(220, result.suites.length * 56 + 80);

  const timingData = result.suites.map((suite) => {
    const pick = (stats: TimingStats) =>
      roundMs(timingStat === "p99" ? stats.p99_ns : stats.median_ns);
    return {
      suite_id: suite.suite_id,
      keygen: pick(suite.timings.keygen),
      sign: pick(suite.timings.sign),
      verify: pick(suite.timings.verify),
    };
  });

  return (
    <div className="space-y-4">
      <BenchmarkResultSummary result={result} />

      <div className="grid gap-4 xl:grid-cols-2">
        <ChartFrame
          title="Suite sizes — pk / sk / sig"
          description="Byte sizes returned by the benchmark for each suite's public key, secret key and signature."
          provenance={benchmarkProvenance(result, "size comparison")}
        >
          <ChartContainer config={SIZE_CONFIG} className="w-full" style={{ height: sizeHeight }}>
            <BarChart
              data={sizeData}
              layout="vertical"
              accessibilityLayer
              margin={{ top: 8, right: 24, bottom: 4, left: 8 }}
            >
              <CartesianGrid horizontal={false} />
              <XAxis
                type="number"
                tickLine={false}
                axisLine={false}
                tickMargin={8}
                tickFormatter={(value) => formatBytesCompact(Number(value))}
              />
              <YAxis
                type="category"
                dataKey="suite_id"
                tickLine={false}
                axisLine={false}
                width={140}
              />
              <ChartTooltip content={<ChartTooltipContent />} />
              <ChartLegend content={<ChartLegendContent />} />
              <Bar
                dataKey="pk_bytes"
                fill="var(--color-pk_bytes)"
                radius={[0, 3, 3, 0]}
                isAnimationActive={!reducedMotion}
              />
              <Bar
                dataKey="sk_bytes"
                fill="var(--color-sk_bytes)"
                radius={[0, 3, 3, 0]}
                isAnimationActive={!reducedMotion}
              />
              <Bar
                dataKey="sig_bytes"
                fill="var(--color-sig_bytes)"
                radius={[0, 3, 3, 0]}
                isAnimationActive={!reducedMotion}
              />
            </BarChart>
          </ChartContainer>
          <SizeTable result={result} />
        </ChartFrame>

        <ChartFrame
          title={`Suite timings — keygen / sign / verify (${timingStat})`}
          description="Bar values are milliseconds converted from the returned nanoseconds. p99 is the default view; median uses the returned median_ns."
          provenance={benchmarkProvenance(result, "timing comparison")}
          actions={
            <ToggleGroup
              type="single"
              value={timingStat}
              onValueChange={(value) => {
                if (value === "p99" || value === "median") {
                  setTimingStat(value);
                }
              }}
              aria-label="Timing statistic"
              variant="outline"
              size="sm"
            >
              <ToggleGroupItem value="p99" className="px-2 font-mono text-[10px]">
                p99
              </ToggleGroupItem>
              <ToggleGroupItem value="median" className="px-2 font-mono text-[10px]">
                median
              </ToggleGroupItem>
            </ToggleGroup>
          }
        >
          <ChartContainer config={TIMING_CONFIG} className="w-full" style={{ height: sizeHeight }}>
            <BarChart
              data={timingData}
              layout="vertical"
              accessibilityLayer
              margin={{ top: 8, right: 24, bottom: 4, left: 8 }}
            >
              <CartesianGrid horizontal={false} />
              <XAxis
                type="number"
                tickLine={false}
                axisLine={false}
                tickMargin={8}
                tickFormatter={(value) => formatAxisMs(Number(value))}
              />
              <YAxis
                type="category"
                dataKey="suite_id"
                tickLine={false}
                axisLine={false}
                width={140}
              />
              <ChartTooltip content={<ChartTooltipContent />} />
              <ChartLegend content={<ChartLegendContent />} />
              <Bar
                dataKey="keygen"
                fill="var(--color-keygen)"
                radius={[0, 3, 3, 0]}
                isAnimationActive={!reducedMotion}
              />
              <Bar
                dataKey="sign"
                fill="var(--color-sign)"
                radius={[0, 3, 3, 0]}
                isAnimationActive={!reducedMotion}
              />
              <Bar
                dataKey="verify"
                fill="var(--color-verify)"
                radius={[0, 3, 3, 0]}
                isAnimationActive={!reducedMotion}
              />
            </BarChart>
          </ChartContainer>
          <TimingTable result={result} />
          <p className="mt-2 text-[11px] text-muted-foreground">
            Exact nanosecond values as returned in the benchmark result; axis ticks use µs/ms/s
            formatting only for display.
          </p>
        </ChartFrame>
      </div>

      <DepthCharts result={result} />

      {result.kem ? (
        <KemBenchmarkView kem={result.kem} result={result} />
      ) : (
        <p className="rounded-md border border-dashed border-border/70 px-4 py-3 text-xs text-muted-foreground">
          This benchmark result does not include <code className="font-mono">result.kem</code>, so
          no KEM transport sizes or timings are shown.
        </p>
      )}
    </div>
  );
}
