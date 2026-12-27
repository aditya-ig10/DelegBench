import {
  Ban,
  CheckCircle2,
  Clock,
  FolderArchive,
  Loader2,
  RefreshCw,
  XCircle,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";
import { Link } from "react-router-dom";
import { toast } from "sonner";

import type { RunStatus } from "@/api/client";
import { useRunsQuery } from "@/api/hooks";
import { Reveal } from "@/components/motion";
import { PageHeader } from "@/components/shell/PageHeader";
import { EmptyState } from "@/components/states/EmptyState";
import { ErrorState } from "@/components/states/ErrorState";
import { LoadingState } from "@/components/states/LoadingState";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Kbd } from "@/components/ui/kbd";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { usePlaybackStore } from "@/stores/playback-store";
import { useUiStore } from "@/stores/ui-store";

const STATUS_META: Record<RunStatus, { icon: LucideIcon; className: string }> = {
  queued: { icon: Clock, className: "text-muted-foreground" },
  running: { icon: Loader2, className: "text-primary animate-spin" },
  completed: { icon: CheckCircle2, className: "text-allow" },
  failed: { icon: XCircle, className: "text-deny" },
  cancelled: { icon: Ban, className: "text-muted-foreground" },
};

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

export function RunsPage() {
  const runsQuery = useRunsQuery({ limit: 50 });
  const selectedRunId = usePlaybackStore((state) => state.runId);
  const setRunId = usePlaybackStore((state) => state.setRunId);
  const hiddenRunIds = useUiStore((state) => state.hiddenRunIds);
  const runs = (runsQuery.data?.runs ?? []).filter((run) => !hiddenRunIds.includes(run.run_id));
  const totalVisible =
    hiddenRunIds.length > 0 ? runs.length : (runsQuery.data?.total ?? runs.length);

  const selectRun = (runId: string) => {
    setRunId(runId);
    toast.success(`Run ${runId} selected`, {
      description: "Shared across all pages.",
    });
  };

  return (
    <>
      <PageHeader
        title="Runs & Reproducibility"
        description="Recorded benchmark runs with their systems, seeds, and commit hashes."
        actions={
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => void runsQuery.refetch()}
            disabled={runsQuery.isFetching}
          >
            <RefreshCw
              className={runsQuery.isFetching ? "size-3.5 animate-spin" : "size-3.5"}
              aria-hidden="true"
            />
            Refresh
          </Button>
        }
      />

      {runsQuery.isPending ? (
        <LoadingState label="Loading run index from the API…" rows={5} />
      ) : runsQuery.isError ? (
        <ErrorState
          title="Run index unavailable"
          error={runsQuery.error}
          message={
            runsQuery.error instanceof Error
              ? `${runsQuery.error.message} Start the API with make dev, then retry.`
              : undefined
          }
          onRetry={() => void runsQuery.refetch()}
        />
      ) : runs.length === 0 ? (
        <EmptyState
          icon={FolderArchive}
          title="No benchmark runs yet"
          description="Run the harness to write a real results bundle."
          hint={
            <span className="inline-flex flex-wrap items-center gap-2">
              Create one with <Kbd>make bench-quick</Kbd> then refresh.
            </span>
          }
          action={
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => void runsQuery.refetch()}
            >
              <RefreshCw className="size-3.5" aria-hidden="true" />
              Refresh run index
            </Button>
          }
        />
      ) : (
        <Reveal delay={0.08} className="space-y-3">
          <div className="flex flex-wrap items-baseline justify-between gap-2 text-xs text-muted-foreground">
            <span className="font-mono tabular-nums">{totalVisible} runs</span>
            <span className="font-mono">GET /runs</span>
          </div>
          <div className="max-h-[65vh] overflow-auto rounded-lg border border-border bg-card">
            <Table>
              <TableHeader className="sticky top-0 z-10 bg-card">
                <TableRow className="hover:bg-transparent">
                  <TableHead className="px-4 text-xs font-medium">Run</TableHead>
                  <TableHead className="text-xs font-medium">Status</TableHead>
                  <TableHead className="text-xs font-medium">Systems</TableHead>
                  <TableHead className="text-xs font-medium">Seeds</TableHead>
                  <TableHead className="text-xs font-medium">Commit</TableHead>
                  <TableHead className="text-xs font-medium">Created</TableHead>
                  <TableHead className="px-4 text-right text-xs font-medium">Select</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {runs.map((run) => {
                  const isSelected = selectedRunId === run.run_id;
                  const meta = STATUS_META[run.status];
                  const StatusIcon = meta.icon;
                  return (
                    <TableRow key={run.run_id} data-state={isSelected ? "selected" : undefined}>
                      <TableCell className="px-4 py-3">
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-xs text-foreground">{run.run_id}</span>
                          {run.demo_seed ? (
                            <Badge
                              variant="outline"
                              className="h-4 rounded-sm border-warn/50 px-1 font-mono text-[9px] text-warn"
                            >
                              DEMO SEED
                            </Badge>
                          ) : null}
                        </div>
                      </TableCell>
                      <TableCell className="py-3">
                        <span className="inline-flex items-center gap-1.5 text-xs text-foreground">
                          <StatusIcon className={`size-3.5 ${meta.className}`} aria-hidden="true" />
                          {run.status}
                        </span>
                      </TableCell>
                      <TableCell className="max-w-[180px] truncate py-3 font-mono text-xs text-muted-foreground">
                        {run.config.systems.join(", ")}
                      </TableCell>
                      <TableCell className="py-3 font-mono text-xs tabular-nums text-muted-foreground">
                        {run.config.seed} +{run.config.n_seeds - 1}
                      </TableCell>
                      <TableCell className="py-3 font-mono text-xs text-muted-foreground">
                        {run.git_commit ? run.git_commit.slice(0, 7) : "—"}
                      </TableCell>
                      <TableCell className="py-3 font-mono text-xs tabular-nums text-muted-foreground">
                        {formatTimestamp(run.created_at)}
                      </TableCell>
                      <TableCell className="px-4 py-3 text-right">
                        <Button
                          type="button"
                          variant={isSelected ? "secondary" : "ghost"}
                          size="xs"
                          onClick={() => selectRun(run.run_id)}
                          aria-pressed={isSelected}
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
          <p className="text-xs text-muted-foreground">
            Generate a bundle with <code className="font-mono text-foreground">make bench-quick</code>{" "}
            or inspect a run in{" "}
            <Link
              to="/results"
              className="font-medium text-primary underline underline-offset-4 hover:opacity-80"
            >
              Benchmark results
            </Link>
            .
          </p>
        </Reveal>
      )}
    </>
  );
}
