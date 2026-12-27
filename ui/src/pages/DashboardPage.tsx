import {
  Activity,
  ArrowRight,
  Ban,
  CheckCircle2,
  Clock,
  Dices,
  GitBranch,
  Layers,
  Loader2,
  Scale,
  ServerOff,
  XCircle,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";
import { Link } from "react-router-dom";
import { toast } from "sonner";

import type { RunStatus } from "@/api/client";
import { useRunsQuery, useRunSummaryQuery } from "@/api/hooks";
import { Reveal, SplitText, StaggerGroup, StaggerItem } from "@/components/motion";
import { PageHeader } from "@/components/shell/PageHeader";
import { EmptyState } from "@/components/states/EmptyState";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { NAV_ITEMS } from "@/lib/navigation";
import { usePlaybackStore } from "@/stores/playback-store";
import { useUiStore } from "@/stores/ui-store";

const STATUS_META: Record<RunStatus, { icon: LucideIcon; className: string }> = {
  queued: { icon: Clock, className: "text-muted-foreground" },
  running: { icon: Loader2, className: "text-primary animate-spin" },
  completed: { icon: CheckCircle2, className: "text-allow" },
  failed: { icon: XCircle, className: "text-deny" },
  cancelled: { icon: Ban, className: "text-muted-foreground" },
};

const QUICK_NAV = NAV_ITEMS.filter((item) => item.path !== "/");

function formatDate(value: string | null | undefined): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toISOString().replace("T", " ").replace(/\.\d+Z$/, "Z");
}

function LedgerMetric({
  icon: Icon,
  label,
  value,
}: {
  icon: LucideIcon;
  label: string;
  value: string;
}) {
  return (
    <div className="flex flex-col gap-1.5">
      <dt className="flex items-center gap-1.5 text-xs text-muted-foreground">
        <Icon className="size-3.5 shrink-0" aria-hidden="true" />
        <span>{label}</span>
      </dt>
      <dd className="font-display text-3xl leading-none font-semibold tabular-nums text-foreground">
        {value}
      </dd>
    </div>
  );
}

export function DashboardPage() {
  const runsQuery = useRunsQuery({ limit: 8 }, { retry: false });
  const selectedRunId = usePlaybackStore((state) => state.runId);
  const setRunId = usePlaybackStore((state) => state.setRunId);
  const hiddenRunIds = useUiStore((state) => state.hiddenRunIds);
  const runs = (runsQuery.data?.runs ?? []).filter((run) => !hiddenRunIds.includes(run.run_id));

  const activeRun =
    runs.find((run) => run.run_id === selectedRunId) ??
    runs.find((run) => run.status === "completed") ??
    null;
  const summaryQuery = useRunSummaryQuery(activeRun?.run_id ?? null, {
    enabled: activeRun?.status === "completed",
    retry: false,
  });
  const summary = summaryQuery.data;

  const selectRun = (runId: string) => {
    setRunId(runId);
    toast.success(`Selected ${runId}`);
  };

  return (
    <>
      {/* Step 1: Page header (animates immediately on mount) */}
      <PageHeader
        title="Dashboard"
        description="Benchmark delegation protocols, replay runs live, and inspect attack outcomes."
        actions={
          <>
            <Button asChild variant="outline" size="sm">
              <Link to="/live">
                <Activity className="size-3.5" aria-hidden="true" />
                Live simulation
              </Link>
            </Button>
            <Button asChild size="sm">
              <Link to="/runs">
                Browse runs
                <ArrowRight className="size-3.5" aria-hidden="true" />
              </Link>
            </Button>
          </>
        }
      />

      {runs.length === 0 ? (
        <EmptyState
          icon={ServerOff}
          title={runsQuery.isError ? "API is offline" : "No benchmark runs yet"}
          description={
            runsQuery.isError
              ? "Start the local API to load recorded benchmark runs and metrics."
              : "Run the harness to create a results bundle. Nothing here uses placeholder numbers."
          }
          hint={
            <>
              Start the server with <code className="font-mono text-foreground">make dev</code> or
              generate a bundle with{" "}
              <code className="font-mono text-foreground">make bench-quick</code>.
            </>
          }
          action={
            <Button asChild variant="outline" size="sm">
              <Link to="/runs">Open Runs</Link>
            </Button>
          }
        />
      ) : (
        <div className="space-y-8">
          {/* Step 2: Active run ledger strip */}
          {summary ? (
            <Reveal delay={0.28}>
              <section aria-label="Selected run summary" className="space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
                  <div className="flex items-center gap-2">
                    <span>Active run</span>
                    <code className="font-mono font-medium text-foreground">{summary.run_id}</code>
                    {summary.provenance.demo_seed ? (
                      <Badge
                        variant="outline"
                        className="h-4.5 rounded-sm border-warn/50 px-1.5 font-mono text-[10px] text-warn"
                      >
                        DEMO SEED
                      </Badge>
                    ) : null}
                  </div>
                  <Link
                    to="/results"
                    onClick={() => setRunId(summary.run_id)}
                    className="inline-flex items-center gap-1 font-medium text-primary hover:underline"
                  >
                    Open full results
                    <ArrowRight className="size-3.5" aria-hidden="true" />
                  </Link>
                </div>
                <dl className="grid grid-cols-2 border-y border-border sm:grid-cols-4">
                  <Reveal
                    delay={0.34}
                    className="border-r border-b border-border py-4 pr-4 sm:border-b-0 sm:pr-6"
                  >
                    <LedgerMetric
                      icon={Layers}
                      label="Systems"
                      value={String(summary.systems.length)}
                    />
                  </Reveal>
                  <Reveal
                    delay={0.4}
                    className="border-b border-border py-4 pl-4 sm:border-r sm:border-b-0 sm:px-6"
                  >
                    <LedgerMetric
                      icon={Dices}
                      label="Seeds"
                      value={String(summary.seeds.length)}
                    />
                  </Reveal>
                  <Reveal delay={0.46} className="border-r border-border py-4 pr-4 sm:px-6">
                    <LedgerMetric
                      icon={Scale}
                      label="Decisions"
                      value={summary.provenance.n_decisions.toLocaleString("en-US")}
                    />
                  </Reveal>
                  <Reveal delay={0.52} className="py-4 pl-4 sm:pl-6">
                    <LedgerMetric
                      icon={GitBranch}
                      label="Depth"
                      value={String(summary.config.depth)}
                    />
                  </Reveal>
                </dl>
              </section>
            </Reveal>
          ) : null}

          {/* Step 3: Recent runs section */}
          <section aria-label="Recent runs" className="space-y-3">
            <div className="flex items-baseline justify-between">
              <h2 className="font-display text-xl font-semibold text-foreground">
                <SplitText text="Recent runs" inView delay={0.48} />
              </h2>
              <Link to="/runs" className="text-xs font-medium text-primary hover:underline">
                View all runs
              </Link>
            </div>
            <Reveal inView delay={0.58}>
              <div className="overflow-x-auto rounded-lg border border-border bg-card">
                <Table>
                  <TableHeader>
                    <TableRow className="hover:bg-transparent">
                      <TableHead className="px-4 text-xs font-medium">Run</TableHead>
                      <TableHead className="text-xs font-medium">Status</TableHead>
                      <TableHead className="text-xs font-medium">Systems</TableHead>
                      <TableHead className="text-xs font-medium">Created</TableHead>
                      <TableHead className="px-4 text-right text-xs font-medium">Action</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {runs.map((run) => {
                      const isSelected = selectedRunId === run.run_id;
                      const meta = STATUS_META[run.status];
                      const StatusIcon = meta.icon;
                      return (
                        <TableRow key={run.run_id} data-state={isSelected ? "selected" : undefined}>
                          <TableCell className="px-4 font-mono text-xs text-foreground">
                            {run.run_id}
                          </TableCell>
                          <TableCell>
                            <span className="inline-flex items-center gap-1.5 text-xs text-foreground">
                              <StatusIcon
                                className={`size-3.5 shrink-0 ${meta.className}`}
                                aria-hidden="true"
                              />
                              {run.status}
                            </span>
                          </TableCell>
                          <TableCell className="max-w-[220px] truncate font-mono text-xs text-muted-foreground">
                            {run.config.systems.join(", ")}
                          </TableCell>
                          <TableCell className="font-mono text-xs tabular-nums text-muted-foreground">
                            {formatDate(run.created_at)}
                          </TableCell>
                          <TableCell className="px-4 text-right">
                            <Button
                              type="button"
                              variant={isSelected ? "secondary" : "ghost"}
                              size="xs"
                              className={isSelected ? "" : "-mr-2"}
                              onClick={() => selectRun(run.run_id)}
                            >
                              {isSelected ? "Selected" : "Select"}
                            </Button>
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              </div>
            </Reveal>
          </section>
        </div>
      )}

      {/* Step 4: Jump to section (triggers as you scroll into view) */}
      <section aria-label="Jump to" className="space-y-2">
        <h2 className="font-display text-xl font-semibold text-foreground">
          <SplitText text="Jump to" inView delay={0.06} />
        </h2>
        <StaggerGroup
          inView
          delay={0.14}
          stagger={0.05}
          className="border-y border-border sm:grid sm:grid-cols-2 sm:gap-x-10"
        >
          {QUICK_NAV.map((item) => {
            const Icon = item.icon;
            return (
              <StaggerItem
                key={item.path}
                className="border-b border-border last:border-b-0 sm:[&:nth-last-child(-n+2)]:border-b-0"
              >
                <Link
                  to={item.path}
                  className="group flex items-center gap-3 py-3.5 transition-colors"
                >
                  <Icon
                    className="size-4.5 shrink-0 text-muted-foreground transition-colors group-hover:text-primary"
                    aria-hidden="true"
                  />
                  <div className="min-w-0 flex-1">
                    <p className="text-sm font-medium text-foreground transition-colors group-hover:text-primary">
                      {item.title}
                    </p>
                    <p className="truncate text-xs text-muted-foreground">{item.shortHint}</p>
                  </div>
                  <ArrowRight
                    className="size-4 shrink-0 text-muted-foreground transition-transform duration-200 group-hover:translate-x-1 group-hover:text-primary"
                    aria-hidden="true"
                  />
                </Link>
              </StaggerItem>
            );
          })}
        </StaggerGroup>
      </section>
    </>
  );
}
