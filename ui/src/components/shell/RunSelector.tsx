import { History } from "lucide-react";

import { useRunsQuery } from "@/api/hooks";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { usePlaybackStore } from "@/stores/playback-store";

export function RunSelector() {
  const runId = usePlaybackStore((state) => state.runId);
  const setRunId = usePlaybackStore((state) => state.setRunId);
  const runsQuery = useRunsQuery({ limit: 50 }, { retry: false });
  const runs = runsQuery.data?.runs ?? [];

  const placeholder = runsQuery.isPending
    ? "Loading runs…"
    : runsQuery.isError
      ? "API offline"
      : runs.length === 0
        ? "No runs"
        : "Select run";

  const disabled = runsQuery.isPending || runsQuery.isError || runs.length === 0;
  const hasSelected = runId !== null && runs.some((run) => run.run_id === runId);
  const value = runId !== null && (hasSelected || runsQuery.isSuccess) ? runId : undefined;

  return (
    <div className="min-w-0" data-testid="run-selector">
      <Select
        value={value}
        onValueChange={(next) => setRunId(next)}
        disabled={disabled}
      >
        <SelectTrigger
          size="sm"
          aria-label="Select benchmark run"
          title={
            runsQuery.isError
              ? "Run index unavailable — API offline"
              : "Selected run is shared by every DelegBench surface"
          }
          className="h-8 w-28 bg-background/60 px-2 text-xs sm:px-2.5 md:w-36 lg:w-52"
        >
          <History
            className="hidden size-3.5 shrink-0 text-muted-foreground sm:block"
            aria-hidden="true"
          />
          <SelectValue placeholder={placeholder} />
        </SelectTrigger>
        <SelectContent position="popper" align="end">
          {runId !== null && !hasSelected ? (
            <SelectItem value={runId}>
              <span className="font-mono text-xs">{runId}</span>
              <span className="ml-2 text-[11px] text-muted-foreground">not indexed</span>
            </SelectItem>
          ) : null}
          {runs.map((run) => (
            <SelectItem key={run.run_id} value={run.run_id}>
              <span className="font-mono text-xs">{run.run_id}</span>
              <span className="ml-2 text-[11px] text-muted-foreground">{run.status}</span>
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </div>
  );
}
