import {
  AlertTriangle,
  BarChart3,
  ChevronDown,
  Copy,
  Crosshair,
  Download,
  Filter,
  HardDrive,
  Image as ImageIcon,
  LayoutGrid,
  RotateCw,
  ShieldCheck,
  TableProperties,
  Timer,
} from "lucide-react";
import { useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { toast } from "sonner";

import type { RunStatus } from "@/api/client";
import { useRunQuery, useRunSummaryQuery } from "@/api/hooks";
import { motion } from "framer-motion";
import { EASE_PREMIUM, Reveal } from "@/components/motion";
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
import {
  buildLatexTable,
  buildResultsCsv,
  buildResultsJson,
  collectChartTargets,
  copyTextToClipboard,
  downloadText,
  exportElementAsPng,
  type ChartExportTarget,
} from "@/features/results/export";
import { FalseDenialTab } from "@/features/results/FalseDenialTab";
import { LatencyTab } from "@/features/results/LatencyTab";
import { formatCount, type ResultsViewMeta } from "@/features/results/model";
import { OverviewTab } from "@/features/results/OverviewTab";
import { TokenTab } from "@/features/results/TokenTab";
import {
  normalizeSeedSelection,
  toggleSeed,
  useResultsData,
} from "@/features/results/useResultsData";
import { usePlaybackStore } from "@/stores/playback-store";

const STATUS_DOT: Record<RunStatus, string> = {
  queued: "bg-muted-foreground",
  running: "bg-primary",
  completed: "bg-allow",
  failed: "bg-deny",
  cancelled: "bg-muted-foreground",
};

const TABS = [
  { value: "overview", label: "Overview", icon: LayoutGrid },
  { value: "detection", label: "Detection", icon: ShieldCheck },
  { value: "false-denial", label: "False denial", icon: AlertTriangle },
  { value: "latency", label: "Latency", icon: Timer },
  { value: "token-size", label: "Token size", icon: HardDrive },
  { value: "adaptive", label: "Adaptive", icon: Crosshair },
  { value: "capabilities", label: "Capabilities", icon: TableProperties },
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

function MetaItem({ label, value }: { label: string; value: string }) {
  return (
    <div className="min-w-0">
      <dt className="text-[11px] text-muted-foreground">{label}</dt>
      <dd className="truncate font-mono text-xs tabular-nums text-foreground" title={value}>
        {value}
      </dd>
    </div>
  );
}

export function ResultsExplorer() {
  const runId = usePlaybackStore((state) => state.runId);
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
    toast.success("CSV exported", { description: `${baseName}-results.csv` });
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
    toast.success("JSON exported", { description: `${baseName}-results.json` });
  };

  const handleCopyLatex = async () => {
    if (!activeSummary) {
      return;
    }
    try {
      await copyTextToClipboard(buildLatexTable(activeSummary, selectedSeeds, exportOptions));
      toast.success("LaTeX table copied");
    } catch (error) {
      toast.error("Could not copy LaTeX table", {
        description: error instanceof Error ? error.message : "Clipboard unavailable.",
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
      toast.success(`${filename}.${result} exported`);
    } catch (error) {
      toast.error("Could not export chart", {
        description: error instanceof Error ? error.message : "No chart SVG found.",
      });
    }
  };

  const header = (
    <PageHeader
      title="Benchmark results"
      description="Compare protocol detection, false denial, latency, token growth, and capabilities from a recorded run."
    />
  );

  if (!runId) {
    return (
      <div className="space-y-6">
        {header}
        <EmptyState
          icon={BarChart3}
          title="No run selected"
          description="Select a completed benchmark run from the header bar or browse all runs."
          hint={
            <>
              Run <code className="font-mono text-foreground">make bench-quick</code> to generate a
              results bundle.
            </>
          }
          action={
            <Button asChild variant="outline" size="sm">
              <Link to="/runs">View runs</Link>
            </Button>
          }
        />
      </div>
    );
  }

  if (runQuery.isPending) {
    return (
      <div className="space-y-6">
        {header}
        <LoadingState label="Loading run metadata…" rows={4} />
      </div>
    );
  }

  if (runQuery.isError || !run) {
    return (
      <div className="space-y-6">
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
      <div className="space-y-6">
        {header}
        <ErrorState
          title="This run failed"
          message={run.error || "The harness reported a failure for this run."}
          onRetry={() => {
            void runQuery.refetch();
          }}
          retryLabel="Refresh status"
        />
      </div>
    );
  }

  if (!runCompleted) {
    const percent = Math.max(0, Math.min(100, Math.round((run.progress ?? 0) * 100)));
    return (
      <div className="space-y-6">
        {header}
        <Alert data-testid="run-not-complete">
          <RotateCw
            className={`size-4 ${run.status === "running" ? "motion-safe:animate-spin" : ""}`}
            aria-hidden="true"
          />
          <AlertTitle>Run is {run.status}, results not ready</AlertTitle>
          <AlertDescription>
            <p className="text-sm">
              Progress: <span className="font-mono tabular-nums">{percent}%</span>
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
      <div className="space-y-6">
        {header}
        <LoadingState label="Loading results summary…" rows={6} />
      </div>
    );
  }

  if (summaryQuery.isError || !summary) {
    return (
      <div className="space-y-6">
        {header}
        <ErrorState
          title="No results summary for this run"
          error={summaryQuery.error}
          message={
            summaryQuery.error
              ? undefined
              : "The run completed, but no summary bundle was returned by the API."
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
  const seedLabel = isSubset
    ? `Seeds: ${selectedSeeds.length}/${allSeeds.length}`
    : `Seeds: all (${allSeeds.length})`;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Benchmark results"
        description="Metrics are loaded directly from the selected results bundle. N/A is never counted as zero."
        actions={
          <>
            <Badge
              variant="outline"
              className="h-6 gap-1.5 rounded-sm border-border bg-transparent px-2 font-mono text-[11px]"
              data-testid="results-run-status"
            >
              <span className={`size-1.5 rounded-full ${STATUS_DOT[run.status]}`} aria-hidden="true" />
              {run.status}
            </Badge>
            {demoSeed ? (
              <Badge
                variant="outline"
                className="h-6 rounded-sm border-warn/50 px-2 font-mono text-[10px] text-warn"
                data-testid="demo-seed-badge"
              >
                DEMO SEED
              </Badge>
            ) : null}
          </>
        }
      />

      <Reveal delay={0.06}>
        <section
          aria-label="Selected run"
          className="border-b border-border pb-4"
          data-testid="results-meta"
        >
        <dl className="grid grid-cols-2 gap-x-6 gap-y-3 sm:grid-cols-3 lg:grid-cols-5">
          <div className="col-span-2 min-w-0 sm:col-span-1 lg:col-span-2">
            <dt className="text-[11px] text-muted-foreground">Run</dt>
            <dd className="truncate font-mono text-xs font-medium text-foreground" title={summary.run_id}>
              {summary.run_id}
            </dd>
          </div>
          <MetaItem label="Generated" value={formatTimestamp(summary.generated_at)} />
          <MetaItem label="Decisions" value={formatCount(summary.provenance.n_decisions)} />
          <MetaItem label="Systems" value={formatCount(summary.systems.length)} />
          <MetaItem
            label="Seeds"
            value={isSubset ? `${selectedSeeds.length}/${allSeeds.length}` : formatCount(allSeeds.length)}
          />
          <MetaItem label="Attacks" value={formatCount((summary.attacks ?? []).length)} />
          <MetaItem label="Depth" value={formatCount(summary.config.depth)} />
          <MetaItem label="Workload" value={summary.config.workload_preset} />
          <MetaItem label="Suites" value={summary.config.suites.join(", ") || "—"} />
        </dl>
      </section>
      </Reveal>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button
                type="button"
                variant="outline"
                size="sm"
                data-testid="seed-filter-trigger"
                disabled={allSeeds.length === 0}
              >
                <Filter className="size-3.5" aria-hidden="true" />
                <span className="font-mono text-xs">{seedLabel}</span>
                <ChevronDown className="size-3.5 opacity-60" aria-hidden="true" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="start" className="w-60">
              <DropdownMenuLabel className="text-xs text-muted-foreground">
                Filter seeds
              </DropdownMenuLabel>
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
                onSelect={() => setSeedSelection(null)}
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
              Clear filter
            </Button>
          ) : null}
        </div>

        <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Export results">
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
            LaTeX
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
            <DropdownMenuContent align="end" className="w-64">
              <DropdownMenuLabel className="text-xs text-muted-foreground">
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
            Filtered to {formatCount(selectedSeeds.length)} of {formatCount(allSeeds.length)} seeds
          </AlertTitle>
          <AlertDescription className="text-xs">
            Detection, false denial, latency percentiles, and token sizes are recomputed from the
            decision log. Bootstrap CIs, audit completeness, revocation, and adaptive curves remain
            N/A for subsets.
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="mt-2"
              onClick={() => setSeedSelection(null)}
            >
              Clear filter
            </Button>
          </AlertDescription>
        </Alert>
      ) : null}

      {data.status === "loading" ? (
        <LoadingState
          label={isSubset ? "Recomputing metrics for selected seeds…" : "Preparing results…"}
          rows={6}
        />
      ) : data.status === "error" ? (
        <ErrorState
          title="Could not compute seed-subset metrics"
          error={data.error}
          onRetry={data.refetch}
          retryLabel="Retry"
        />
      ) : activeSummary ? (
        <div ref={tabContentRef}>
          <Tabs
            value={tab}
            onValueChange={(value) => setTab(value as ResultTabValue)}
            className="gap-5"
          >
            <TabsList variant="line" className="overflow-x-auto">
              {TABS.map((item) => {
                const Icon = item.icon;
                return (
                  <TabsTrigger
                    key={item.value}
                    value={item.value}
                    className="flex-none text-[13px]"
                    data-testid={`results-tab-${item.value}`}
                  >
                    <Icon className="size-3.5" aria-hidden="true" />
                    {item.label}
                  </TabsTrigger>
                );
              })}
            </TabsList>
            <TabsContent value="overview" className="mt-0">
              <motion.div
                key="overview"
                initial={{ opacity: 0, y: 8, filter: "blur(4px)" }}
                animate={{ opacity: 1, y: 0, filter: "blur(0px)" }}
                transition={{ duration: 0.3, ease: EASE_PREMIUM }}
              >
                <OverviewTab summary={activeSummary} meta={meta} />
              </motion.div>
            </TabsContent>
            <TabsContent value="detection" className="mt-0">
              <motion.div
                key="detection"
                initial={{ opacity: 0, y: 8, filter: "blur(4px)" }}
                animate={{ opacity: 1, y: 0, filter: "blur(0px)" }}
                transition={{ duration: 0.3, ease: EASE_PREMIUM }}
              >
                <DetectionTab summary={activeSummary} meta={meta} />
              </motion.div>
            </TabsContent>
            <TabsContent value="false-denial" className="mt-0">
              <motion.div
                key="false-denial"
                initial={{ opacity: 0, y: 8, filter: "blur(4px)" }}
                animate={{ opacity: 1, y: 0, filter: "blur(0px)" }}
                transition={{ duration: 0.3, ease: EASE_PREMIUM }}
              >
                <FalseDenialTab summary={activeSummary} meta={meta} />
              </motion.div>
            </TabsContent>
            <TabsContent value="latency" className="mt-0">
              <motion.div
                key="latency"
                initial={{ opacity: 0, y: 8, filter: "blur(4px)" }}
                animate={{ opacity: 1, y: 0, filter: "blur(0px)" }}
                transition={{ duration: 0.3, ease: EASE_PREMIUM }}
              >
                <LatencyTab summary={activeSummary} meta={meta} />
              </motion.div>
            </TabsContent>
            <TabsContent value="token-size" className="mt-0">
              <motion.div
                key="token-size"
                initial={{ opacity: 0, y: 8, filter: "blur(4px)" }}
                animate={{ opacity: 1, y: 0, filter: "blur(0px)" }}
                transition={{ duration: 0.3, ease: EASE_PREMIUM }}
              >
                <TokenTab summary={activeSummary} meta={meta} />
              </motion.div>
            </TabsContent>
            <TabsContent value="adaptive" className="mt-0">
              <motion.div
                key="adaptive"
                initial={{ opacity: 0, y: 8, filter: "blur(4px)" }}
                animate={{ opacity: 1, y: 0, filter: "blur(0px)" }}
                transition={{ duration: 0.3, ease: EASE_PREMIUM }}
              >
                <AdaptiveTab summary={activeSummary} meta={meta} />
              </motion.div>
            </TabsContent>
            <TabsContent value="capabilities" className="mt-0">
              <motion.div
                key="capabilities"
                initial={{ opacity: 0, y: 8, filter: "blur(4px)" }}
                animate={{ opacity: 1, y: 0, filter: "blur(0px)" }}
                transition={{ duration: 0.3, ease: EASE_PREMIUM }}
              >
                <CapabilitiesTab summary={activeSummary} meta={meta} />
              </motion.div>
            </TabsContent>
          </Tabs>
        </div>
      ) : null}
    </div>
  );
}
