import { FolderGit2, RefreshCw } from "lucide-react";
import { Link } from "react-router-dom";
import { toast } from "sonner";

import { useRunsQuery } from "@/api/hooks";
import type { RunStatus } from "@/api/client";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Kbd } from "@/components/ui/kbd";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { PageHeader } from "@/components/shell/PageHeader";
import { EmptyState } from "@/components/states/EmptyState";
import { ErrorState } from "@/components/states/ErrorState";
import { LoadingState } from "@/components/states/LoadingState";
import { usePlaybackStore } from "@/stores/playback-store";

const STATUS_CLASS: Record<RunStatus, string> = {
  queued: "border-border text-muted-foreground",
  running: "border-vdap/50 bg-vdap/10 text-foreground",
  completed: "border-allow/50 bg-allow/10 text-foreground",
  failed: "border-deny/50 bg-deny/10 text-foreground",
  cancelled: "border-border text-muted-foreground",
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
  const runs = runsQuery.data?.runs ?? [];

  const selectRun = (runId: string) => {
    setRunId(runId);
    toast.success(`Run ${runId} selected`, {
      description: "The selection is shared by every DelegBench surface.",
    });
  };

  return (
    <>
      <PageHeader
        kicker="RUNS · run index"
        title="Runs & Reproducibility"
        description="Every harness run indexed by the API: config, seeds, git commit and environment. Run detail, bundle download and re-run actions arrive with the results module."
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
        <Card className="border-border/80 p-5">
          <LoadingState label="Loading run index from the API…" rows={5} />
        </Card>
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
          icon={FolderGit2}
          title="No benchmark runs yet"
          description="Run the harness to write a real results bundle. The UI reads runs from the API and never renders placeholder metrics."
          hint={
            <span className="inline-flex flex-wrap items-center gap-2">
              Create one with <Kbd>make bench-quick</Kbd> then refresh this index.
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
        <Card className="gap-0 overflow-hidden border-border/80 py-0">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/70 px-4 py-3">
            <div className="flex items-center gap-2">
              <h2 className="text-sm font-medium tracking-tight">Run index</h2>
              <Badge
                variant="outline"
                className="h-5 border-border px-1.5 font-mono text-[10px] tabular-nums"
              >
                {runsQuery.data?.total ?? runs.length} runs
              </Badge>
            </div>
            <span className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
              GET /runs · limit 50
            </span>
          </div>
          <div className="max-h-[60vh] overflow-auto">
            <Table>
              <TableHeader className="sticky top-0 z-10 bg-card">
                <TableRow className="hover:bg-transparent">
                  <TableHead className="h-9 text-[10px] uppercase tracking-wider">Run</TableHead>
                  <TableHead className="h-9 text-[10px] uppercase tracking-wider">Status</TableHead>
                  <TableHead className="h-9 text-[10px] uppercase tracking-wider">Systems</TableHead>
                  <TableHead className="h-9 text-[10px] uppercase tracking-wider">Seeds</TableHead>
                  <TableHead className="h-9 text-[10px] uppercase tracking-wider">Commit</TableHead>
                  <TableHead className="h-9 text-[10px] uppercase tracking-wider">Created</TableHead>
                  <TableHead className="h-9 text-right text-[10px] uppercase tracking-wider">
                    Select
                  </TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {runs.map((run) => {
                  const isSelected = selectedRunId === run.run_id;
                  return (
                    <TableRow key={run.run_id} data-state={isSelected ? "selected" : undefined}>
                      <TableCell className="py-2">
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-xs text-foreground">{run.run_id}</span>
                          {run.demo_seed ? (
                            <Badge
                              variant="outline"
                              className="h-4 border-warn/60 bg-warn/10 px-1 font-mono text-[9px]"
                            >
                              DEMO SEED
                            </Badge>
                          ) : null}
                        </div>
                      </TableCell>
                      <TableCell className="py-2">
                        <Badge
                          variant="outline"
                          className={`h-5 px-1.5 font-mono text-[10px] ${STATUS_CLASS[run.status]}`}
                        >
                          {run.status}
                        </Badge>
                      </TableCell>
                      <TableCell className="max-w-[180px] truncate py-2 font-mono text-[11px] text-muted-foreground">
                        {run.config.systems.join(", ")}
                      </TableCell>
                      <TableCell className="py-2 font-mono text-[11px] tabular-nums text-muted-foreground">
                        {run.config.seed} +{run.config.n_seeds - 1}
                      </TableCell>
                      <TableCell className="py-2 font-mono text-[11px] text-muted-foreground">
                        {run.git_commit ? run.git_commit.slice(0, 7) : "—"}
                      </TableCell>
                      <TableCell className="py-2 font-mono text-[11px] tabular-nums text-muted-foreground">
                        {formatTimestamp(run.created_at)}
                      </TableCell>
                      <TableCell className="py-2 text-right">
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
          <div className="border-t border-border/70 px-4 py-2.5 text-[11px] text-muted-foreground">
            Need a bundle? Run <code className="font-mono text-foreground">make bench-quick</code>{" "}
            and refresh. Full run detail and exports are planned in the results module.
          </div>
        </Card>
      )}

      <p className="text-xs text-muted-foreground">
        Run detail, env.json and re-run actions will be added here; the API hooks for summary,
        decisions and environment are already wired in{" "}
        <Link to="/results" className="underline decoration-border underline-offset-4 hover:text-foreground">
          the results surface
        </Link>
        .
      </p>
    </>
  );
}
