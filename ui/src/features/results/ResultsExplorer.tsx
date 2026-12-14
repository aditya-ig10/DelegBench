import {
  ChartColumn as ChartIcon,
  ChevronDown,
  Copy,
  Download,
  Filter,
  Image as ImageIcon,
  RotateCw,
} from "lucide-react";
import { useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { toast } from "sonner";

import { useRunQuery, useRunSummaryQuery } from "@/api/hooks";
import type { RunStatus } from "@/api/client";
import { PageHeader } from "@/components/shell/PageHeader";
import { EmptyState } from "@/components/states/EmptyState";
import { ErrorState } from "@/components/states/ErrorState";
import { LoadingState } from "@/components/states/LoadingState";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Progress } from "@/components/ui/progress";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { AdaptiveTab } from "@/features/results/AdaptiveTab";
import { CapabilitiesTab } from "@/features/results/CapabilitiesTab";
import { DetectionTab } from "@/features/results/DetectionTab";
import { FalseDenialTab } from "@/features/results/FalseDenialTab";
import { LatencyTab } from "@/features/results/LatencyTab";
import { OverviewTab } from "@/features/results/OverviewTab";
import { TokenTab } from "@/features/results/TokenTab";
import {
  buildResultsCsv,
  buildResultsJson,
  buildLatexTable,
  collectChartTargets,
  copyTextToClipboard,
  downloadText,
  exportElementAsPng,
  type ChartExportTarget,
} from "@/features/results/export";
import { formatCount, type ResultsViewMeta } from "@/features/results/model";
import {
  normalizeSeedSelection,
  toggleSeed,
  useResultsData,
} from "@/features/results/useResultsData";
import { usePlaybackStore } from "@/stores/playback-store";

const RUN_STATUS_CLASS: Record<RunStatus, string> = {
  queued: "border-border text-muted-foreground",
  running: "border-vdap/50 bg-vdap/10 text-foreground",
  completed: "border-allow/50 bg-allow/10 text-foreground",
  failed: "border-deny/50 bg-deny/10 text-foreground",
  cancelled: "border-border text-muted-foreground",
};

const TABS = [
  { value: "overview", label: "Overview" },
  { value: "detection", label: "Detection" },
  { value: "false-denial", label: "False denial" },
  { value: "latency", label: "Latency" },
  { value: "token-size", label: "Token size" },
  { value: "adaptive", label: "Adaptive" },
  { value: "capabilities", label: "Capabilities" },
] as const;

type ResultTabValue = (typeof TABS)[number]["value"];

function safeSegment(value: string): string {
  return value.replace(/[^A-Za-z0-9._-]+/g, "_");
}

function exportBaseName(
  runId: string,
  meta: ResultsViewMeta,
  selectedSeeds: number[],
  allSeeds: number[],
): string {
  const base = `delegbench-${safeSegment(runId)}`;
  if (!meta.seedFiltered) {
    return base;
  }
  const seedPart = selectedSeeds.length > 0 ? selectedSeeds.join("_") : "none";
  return `${base}-seeds-${seedPart}-of-${allSeeds.length}`;
}

function formatTimestamp(value: string | null | undefined): string {
  if (!value) {
    return "—";
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
  }
  return date.toISOString().replace("T", " ").replace(/\.\d+Z$/, "Z");
}

function MetaChip({ label, value }: { label: string; value: string }) {
  return (
    <div className="min-w-0 rounded-md border border-border/70 bg-muted/20 px-2.5 py-1.5">
      <dt className="font-mono text-[9px] uppercase tracking-[0.14em] text-muted-foreground">
        {label}
      </dt>
      <dd className="truncate font-mono text-xs tabular-nums text-foreground" title={value}>
        {value}
      </dd>
    </div>
  );
}

export function ResultsExplorer() {
  const runId = usePlaybackStore((state) => state.runId);
  // Remount on run change so tab, seed filter and PNG target state reset without effects.
  return <ResultsExplorerForRun key={runId ?? "no-run"} runId={runId} />;
}

function ResultsExplorerForRun({ runId }: { runId: string | null }) {
  const [tab, setTab] = useState<ResultTabValue>("overview");
  const [seedSelection, setSeedSelection] = useState<number[] | null>(null);
  const [pngTargets, setPngTargets] = useState<ChartExportTarget[]>([]);
  const tabContentRef = useRef<HTMLDivElement>(null);

  const runQuery = useRunQuery(runId, { retry: false });
  const run = runQuery.data;
  const runCompleted = run?.status === "completed";
  const summaryQuery = useRunSummaryQuery(runId, {
    enabled: Boolean(runId) && runCompleted,
    retry: false,
  });
  const summary = summaryQuery.data;
  const allSeeds = useMemo(() => summary?.seeds ?? [], [summary]);

  const selectedSeeds = useMemo(
    () =>
      seedSelection === null ? [...allSeeds] : normalizeSeedSelection(allSeeds, seedSelection),
    [seedSelection, allSeeds],
  );

  const data = useResultsData({
    summary,
    runId,
    selectedSeeds,
  });
  const activeSummary = data.summary;
  const meta = data.meta;
  const isSubset = meta.seedFiltered;
  const exportOptions = { derivedFromDecisions: isSubset };
  const baseName = summary
    ? exportBaseName(summary.run_id, meta, selectedSeeds, allSeeds)
    : "delegbench-results";

  const handleExportCsv = () => {
    if (!activeSummary) {
      return;
    }
    downloadText(
      `${baseName}-results.csv`,
      buildResultsCsv(activeSummary, selectedSeeds, exportOptions),
      "text/csv;charset=utf-8",
    );
    toast.success("CSV exported", {
      description: `${baseName}-results.csv · ${
        isSubset ? "metrics derived from selected seed decisions" : "metrics from API summary"
      }`,
    });
  };

  const handleExportJson = () => {
    if (!activeSummary) {
      return;
    }
    downloadText(
      `${baseName}-results.json`,
      buildResultsJson(activeSummary, selectedSeeds, exportOptions),
      "application/json;charset=utf-8",
    );
    toast.success("JSON exported", {
      description: `${baseName}-results.json · seed_scope recorded in payload`,
    });
  };

  const handleCopyLatex = async () => {
    if (!activeSummary) {
      return;
    }
    try {
      await copyTextToClipboard(
        buildLatexTable(activeSummary, selectedSeeds, exportOptions),
      );
      toast.success("LaTeX table copied", {
        description: "Provenance comments are included at the top of the table source.",
      });
    } catch (error) {
      toast.error("Could not copy LaTeX table", {
        description:
          error instanceof Error ? error.message : "Clipboard API is unavailable.",
      });
    }
  };

  const handlePngOpenChange = (open: boolean) => {
    if (open) {
      setPngTargets(collectChartTargets(tabContentRef.current));
    }
  };

  const handlePngExport = async (target: ChartExportTarget) => {
    const filename = `${baseName}-${safeSegment(target.title)}`;
    try {
      const result = await exportElementAsPng(target.element, filename);
      if (result === "png") {
        toast.success(`${filename}.png exported`, {
          description: "Rendered client-side from the chart SVG.",
        });
      } else {
        toast.message(`${filename}.svg exported`, {
          description:
            "PNG rasterization was unavailable in this browser; saved SVG instead.",
        });
      }
    } catch (error) {
      toast.error("Could not export chart", {
        description: error instanceof Error ? error.message : "No chart SVG was found.",
      });
    }
  };

  const header = (
    <PageHeader
      kicker="benchmark analysis"
      title="Benchmark results"
      description="Leaderboard, detection heatmap, false-denial intervals, latency and token-size curves, adaptive budget curves, capability matrix and Pareto scatter — read from a recorded results bundle. N/A is never treated as zero and no metric is simulated here."
    />
  );

  if (!runId) {
    return (
      <div className="space-y-5">
        {header}
        <EmptyState
          icon={ChartIcon}
          title="No run selected"
          description="Charts and tables appear only when a recorded results bundle is selected. Nothing on this surface is a placeholder metric."
          hint={
            <>
              Produce a bundle with{" "}
              <code className="font-mono text-foreground">make bench-quick</code>, then pick its
              run id in the header selector.
            </>
          }
          action={
            <Button asChild variant="outline" size="sm">
              <Link to="/runs">Open Runs &amp; Reproducibility</Link>
            </Button>
          }
        />
      </div>
    );
  }

  if (runQuery.isPending) {
    return (
      <div className="space-y-5">
        {header}
        <LoadingState label="Loading run metadata from the API…" rows={4} />
      </div>
    );
  }

  if (runQuery.isError || !run) {
    return (
      <div className="space-y-5">
        {header}
        <ErrorState
          title="Could not load the selected run"
          error={runQuery.error}
          onRetry={() => {
            void runQuery.refetch();
          }}
        />
      </div>
    );
  }

  if (run.status === "failed") {
    return (
      <div className="space-y-5">
        {header}
        <ErrorState
          title="This run failed"
          message={
            run.error ||
            "The harness reported a failure for this run. No results bundle is available."
          }
          onRetry={() => {
            void runQuery.refetch();
          }}
          retryLabel="Refresh run status"
        />
      </div>
    );
  }

  if (!runCompleted) {
    const percent = Math.max(0, Math.min(100, Math.round((run.progress ?? 0) * 100)));
    return (
      <div className="space-y-5">
        {header}
        <Alert data-testid="run-not-complete">
          <RotateCw
            className={`size-4 ${run.status === "running" ? "motion-safe:animate-spin" : ""}`}
            aria-hidden="true"
          />
          <AlertTitle>
            Run is {run.status} — results are not available yet
          </AlertTitle>
          <AlertDescription>
            <p className="text-sm">
              Summary metrics are written when the harness finishes. Current progress:{" "}
              <span className="font-mono tabular-nums">{percent}%</span>.
            </p>
            <Progress
              value={percent}
              aria-label={`Run progress ${percent}%`}
              className="mt-2 max-w-md"
            />
            <Button asChild variant="outline" size="sm" className="mt-3">
              <Link to="/live">Open Live Simulation</Link>
            </Button>
          </AlertDescription>
        </Alert>
      </div>
    );
  }

  if (summaryQuery.isPending) {
    return (
      <div className="space-y-5">
        {header}
        <LoadingState
          label="Loading results summary from the API…"
          rows={6}
        />
      </div>
    );
  }

  if (summaryQuery.isError || !summary) {
    return (
      <div className="space-y-5">
        {header}
        <ErrorState
          title="No results summary for this run"
          error={summaryQuery.error}
          message={
            summaryQuery.error
              ? undefined
              : "The run is marked completed but no summary bundle was returned by the API."
          }
          onRetry={() => {
            void summaryQuery.refetch();
          }}
          retryLabel="Reload summary"
        />
      </div>
    );
  }

  const demoSeed = Boolean(summary.provenance.demo_seed);
  const seedLabel =
    isSubset
      ? `Seeds: ${selectedSeeds.length}/${allSeeds.length}`
      : `Seeds: all (${allSeeds.length})`;

  return (
    <div className="space-y-5">
      <PageHeader
        kicker="benchmark analysis"
        title="Benchmark results"
        description="Leaderboard, detection heatmap, false-denial intervals, latency and token-size curves, adaptive budget curves, capability matrix and Pareto scatter — read from a recorded results bundle. N/A is never treated as zero and no metric is simulated here."
        actions={
          <>
            <Badge
              variant="outline"
              className={RUN_STATUS_CLASS[run.status]}
              data-testid="results-run-status"
            >
              {run.status}
            </Badge>
            {demoSeed ? (
              <Badge
                variant="outline"
                className="border-warn/50 bg-warn/10 font-mono text-foreground"
                data-testid="demo-seed-badge"
              >
                DEMO SEED
              </Badge>
            ) : null}
          </>
        }
      />

      <section
        aria-label="Selected run"
        className="rounded-lg border border-border/80 bg-card px-4 py-3 shadow-xs"
        data-testid="results-meta"
      >
        <dl className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
          <div className="col-span-2 min-w-0 rounded-md border border-border/70 bg-muted/20 px-2.5 py-1.5">
            <dt className="font-mono text-[9px] uppercase tracking-[0.14em] text-muted-foreground">
              Run id
            </dt>
            <dd
              className="truncate font-mono text-xs text-foreground"
              title={summary.run_id}
            >
              {summary.run_id}
            </dd>
          </div>
          <MetaChip label="Generated" value={formatTimestamp(summary.generated_at)} />
          <MetaChip label="Decisions" value={formatCount(summary.provenance.n_decisions)} />
          <MetaChip label="Systems" value={formatCount(summary.systems.length)} />
          <MetaChip label="Seeds" value={isSubset ? `${selectedSeeds.length}/${allSeeds.length}` : formatCount(allSeeds.length)} />
          <MetaChip label="Attacks" value={formatCount((summary.attacks ?? []).length)} />
          <MetaChip label="Depth" value={formatCount(summary.config.depth)} />
          <MetaChip
            label="Workload"
            value={summary.config.workload_preset}
          />
          <MetaChip
            label="Suites"
            value={summary.config.suites.join(", ") || "—"}
          />
        </dl>
      </section>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button
                type="button"
                variant="outline"
                size="sm"
                title="Filter results by seed"
                data-testid="seed-filter-trigger"
                disabled={allSeeds.length === 0}
              >
                <Filter className="size-3.5" aria-hidden="true" />
                <span className="font-mono text-xs">{seedLabel}</span>
                <ChevronDown className="size-3.5 opacity-60" aria-hidden="true" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="start" className="w-64">
              <DropdownMenuLabel className="text-[10px] uppercase tracking-wider text-muted-foreground">
                Filter seeds
              </DropdownMenuLabel>
              <p className="px-2 pb-1 text-[10px] leading-relaxed text-muted-foreground">
                Subsets recompute supported metrics from the decision log; unsupported metrics
                stay N/A.
              </p>
              {allSeeds.map((seed) => (
                <DropdownMenuCheckboxItem
                  key={seed}
                  checked={selectedSeeds.includes(seed)}
                  onCheckedChange={() => {
                    setSeedSelection(toggleSeed(selectedSeeds, seed));
                  }}
                  onSelect={(event) => event.preventDefault()}
                  className="font-mono text-xs"
                >
                  seed {seed}
                </DropdownMenuCheckboxItem>
              ))}
              <DropdownMenuSeparator />
              <DropdownMenuItem
                disabled={!isSubset}
                onSelect={() => {
                  setSeedSelection(null);
                }}
                className="text-xs"
              >
                All seeds ({allSeeds.length})
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
          {isSubset ? (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => setSeedSelection(null)}
              data-testid="clear-seed-filter"
            >
              Clear seed filter
            </Button>
          ) : null}
        </div>

        <div className="flex flex-wrap items-center gap-2" role="group" aria-label="Export results">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={handleExportCsv}
            disabled={!activeSummary}
            data-testid="export-csv"
          >
            <Download className="size-3.5" aria-hidden="true" />
            CSV
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={handleExportJson}
            disabled={!activeSummary}
            data-testid="export-json"
          >
            <Download className="size-3.5" aria-hidden="true" />
            JSON
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => void handleCopyLatex()}
            disabled={!activeSummary}
            data-testid="copy-latex"
          >
            <Copy className="size-3.5" aria-hidden="true" />
            Copy LaTeX
          </Button>
          <DropdownMenu onOpenChange={handlePngOpenChange}>
            <DropdownMenuTrigger asChild>
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={!activeSummary}
                data-testid="export-png-menu"
              >
                <ImageIcon className="size-3.5" aria-hidden="true" />
                PNG
                <ChevronDown className="size-3.5 opacity-60" aria-hidden="true" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-72">
              <DropdownMenuLabel className="text-[10px] uppercase tracking-wider text-muted-foreground">
                Charts in this tab
              </DropdownMenuLabel>
              {pngTargets.length === 0 ? (
                <DropdownMenuItem disabled className="text-xs">
                  No charts in this tab
                </DropdownMenuItem>
              ) : (
                pngTargets.map((target, index) => (
                  <DropdownMenuItem
                    key={`${target.title}-${index}`}
                    onSelect={() => void handlePngExport(target)}
                    className="text-xs"
                  >
                    <ImageIcon className="size-3.5" aria-hidden="true" />
                    {target.title}
                  </DropdownMenuItem>
                ))
              )}
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </div>

      {isSubset ? (
        <Alert data-testid="seed-subset-notice">
          <Filter className="size-4" aria-hidden="true" />
          <AlertTitle>
            Seed-subset view · metrics derived from {formatCount(selectedSeeds.length)} of{" "}
            {formatCount(allSeeds.length)} seeds
          </AlertTitle>
          <AlertDescription>
            <p className="text-xs leading-relaxed">
              Detection (all and in-scope, including per-attack), false denial (total and by
              workload case), latency percentiles (p50/p95/p99) and token-size statistics
              (mean/p50/p99/per-hop delta) are recomputed in the browser from the paged decision
              log for the selected seeds, using the harness definitions.{" "}
              <span className="font-medium text-foreground">
                Not recomputed for a subset: p99 latency bootstrap CIs, audit completeness,
                revocation metrics and adaptive attack curves
              </span>{" "}
              — they are shown as N/A or empty, never copied from the all-seed summary.
            </p>
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="mt-2"
              onClick={() => setSeedSelection(null)}
            >
              Clear seed filter
            </Button>
          </AlertDescription>
        </Alert>
      ) : null}

      {data.status === "loading" ? (
        <LoadingState
          label={
            isSubset
              ? "Fetching decision records and deriving seed-subset metrics…"
              : "Preparing results view…"
          }
          rows={6}
        />
      ) : data.status === "error" ? (
        <ErrorState
          title="Could not derive seed-subset metrics"
          error={data.error}
          message={
            data.error
              ? `${data.error.message} The all-seed view is still available — clear the seed filter or retry.`
              : "The decision log could not be loaded. Clear the seed filter or retry."
          }
          onRetry={data.refetch}
          retryLabel="Retry decision fetch"
        />
      ) : activeSummary ? (
        <div ref={tabContentRef}>
          <Tabs
            value={tab}
            onValueChange={(value) => setTab(value as ResultTabValue)}
            className="gap-4"
          >
            <TabsList className="flex h-auto w-full flex-wrap justify-start gap-1 p-1 sm:w-fit">
              {TABS.map((item) => (
                <TabsTrigger
                  key={item.value}
                  value={item.value}
                  className="h-7 flex-none px-2.5 text-xs"
                  data-testid={`results-tab-${item.value}`}
                >
                  {item.label}
                </TabsTrigger>
              ))}
            </TabsList>
            <TabsContent value="overview" className="mt-0">
              <OverviewTab summary={activeSummary} meta={meta} />
            </TabsContent>
            <TabsContent value="detection" className="mt-0">
              <DetectionTab summary={activeSummary} meta={meta} />
            </TabsContent>
            <TabsContent value="false-denial" className="mt-0">
              <FalseDenialTab summary={activeSummary} meta={meta} />
            </TabsContent>
            <TabsContent value="latency" className="mt-0">
              <LatencyTab summary={activeSummary} meta={meta} />
            </TabsContent>
            <TabsContent value="token-size" className="mt-0">
              <TokenTab summary={activeSummary} meta={meta} />
            </TabsContent>
            <TabsContent value="adaptive" className="mt-0">
              <AdaptiveTab summary={activeSummary} meta={meta} />
            </TabsContent>
            <TabsContent value="capabilities" className="mt-0">
              <CapabilitiesTab summary={activeSummary} meta={meta} />
            </TabsContent>
          </Tabs>
        </div>
      ) : null}
    </div>
  );
}
