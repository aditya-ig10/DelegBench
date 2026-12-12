import { Columns2, Play, Radio, RefreshCw, ShieldPlus } from "lucide-react";
import { useMemo, useState } from "react";

import {
  useAttacksQuery,
  usePqcSuitesQuery,
  useProtocolsQuery,
  useRunQuery,
  useRunsQuery,
} from "@/api/hooks";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { EmptyState } from "@/components/states/EmptyState";
import { ErrorState } from "@/components/states/ErrorState";
import { LoadingState } from "@/components/states/LoadingState";
import { usePlaybackStore } from "@/stores/playback-store";
import { cn } from "@/lib/utils";

import {
  effectiveLens,
  filterEventsByLens,
  isTerminalStatus,
  lensOptionsFromConfig,
} from "./event-model";
import { buildLiveGraph, describeChainLinks } from "./graph-model";
import {
  compatibleCompareRuns,
  defaultFormDraft,
  describeConfigSummary,
  type LiveRunFormDraft,
} from "./run-config";
import {
  findNextDenialCursor,
  listDenials,
  revealPrefix,
} from "./timeline";
import { usePlaybackTicker } from "./use-playback-ticker";
import { useRunEventStream } from "./use-event-stream";
import { DelegationGraph, GraphDecisionTicker } from "./components/DelegationGraph";
import { EntityDetailsSheet } from "./components/EntityDetailsSheet";
import { EventLog } from "./components/EventLog";
import { PlaybackControls } from "./components/PlaybackControls";
import { RunConfigDrawer, type RunConfigCatalog } from "./components/RunConfigDrawer";
import type { RunLens, RunStatus } from "./types";

const STATUS_CLASS: Record<RunStatus, string> = {
  queued: "border-border text-muted-foreground",
  running: "border-vdap/50 bg-vdap/10 text-foreground",
  completed: "border-allow/50 bg-allow/10 text-foreground",
  failed: "border-deny/50 bg-deny/10 text-foreground",
  cancelled: "border-border text-muted-foreground",
};

export function LiveSimulationPanel() {
  const runId = usePlaybackStore((state) => state.runId);
  const setRunId = usePlaybackStore((state) => state.setRunId);
  const protocolsQuery = useProtocolsQuery();
  const suitesQuery = usePqcSuitesQuery();
  const attacksQuery = useAttacksQuery();
  const [drawerOpen, setDrawerOpen] = useState(false);

  const catalog = useMemo<RunConfigCatalog | null>(() => {
    if (!protocolsQuery.data || !suitesQuery.data || !attacksQuery.data) {
      return null;
    }
    const protocols = protocolsQuery.data.protocols.filter((protocol) => protocol.available);
    const suites = suitesQuery.data.suites
      .filter((suite) => suite.available)
      .map((suite) => suite.suite_id);
    return {
      systems: protocols.map((protocol) => ({
        name: protocol.name,
        version: protocol.version,
        reimplementation: protocol.reimplementation,
        reference: protocol.is_reference,
      })),
      suites,
      attacks: attacksQuery.data.attacks.map((attack) => ({
        id: attack.id,
        class_id: attack.class_id,
        class_number: attack.class_number,
        description: attack.description,
        required_defense_cap: attack.required_defense_cap,
      })),
    };
  }, [protocolsQuery.data, suitesQuery.data, attacksQuery.data]);

  const catalogError = protocolsQuery.error ?? suitesQuery.error ?? attacksQuery.error;
  const catalogLoading =
    protocolsQuery.isPending || suitesQuery.isPending || attacksQuery.isPending;

  const defaultDraft = useMemo<LiveRunFormDraft>(
    () =>
      defaultFormDraft({
        systems: catalog?.systems.map((system) => system.name) ?? [],
        suites: catalog?.suites ?? [],
      }),
    [catalog],
  );

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="font-mono text-[11px] uppercase tracking-[0.16em] text-muted-foreground">
            live playback · N15
          </p>
          <h2 className="text-xl font-semibold tracking-tight text-foreground">
            Live simulation
          </h2>
          <p className="mt-1 max-w-3xl text-sm leading-relaxed text-muted-foreground">
            The delegation graph, playback transport, event log and entity inspector are built
            from recorded harness events streamed over SSE. No events or states are invented in the
            browser.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => {
              void Promise.all([protocolsQuery.refetch(), suitesQuery.refetch(), attacksQuery.refetch()]);
            }}
            disabled={catalogLoading}
            aria-label="Refresh simulation catalog"
          >
            <RefreshCw
              className={cn("size-3.5", catalogLoading && "animate-spin")}
              aria-hidden="true"
            />
            Catalog
          </Button>
          <Button
            type="button"
            size="sm"
            onClick={() => setDrawerOpen(true)}
            disabled={catalog === null}
            data-testid="open-run-config"
            className="gap-1.5"
          >
            <ShieldPlus className="size-3.5" aria-hidden="true" />
            New run
          </Button>
        </div>
      </div>

      {catalogError && !catalog ? (
        <ErrorState
          title="Simulation catalog unavailable"
          error={catalogError}
          onRetry={() => {
            void Promise.all([protocolsQuery.refetch(), suitesQuery.refetch(), attacksQuery.refetch()]);
          }}
        />
      ) : null}

      {runId === null ? (
        <EmptyState
          icon={Radio}
          title="No run selected for playback"
          description="Choose a run in the header selector or create a new simulation run. The graph stays empty until real events arrive."
          hint={
            <>
              A small run finishes in seconds with{" "}
              <code className="font-mono text-foreground">make bench-quick</code>, or start one
              here against the live API.
            </>
          }
          action={
            <Button
              type="button"
              size="sm"
              onClick={() => setDrawerOpen(true)}
              disabled={catalog === null}
              className="gap-1.5"
            >
              <Play className="size-3.5" aria-hidden="true" />
              Configure a simulation run
            </Button>
          }
        />
      ) : (
        <LiveWorkspace key={runId} runId={runId} onOpenDrawer={() => setDrawerOpen(true)} />
      )}

      <RunConfigDrawer
        open={drawerOpen}
        onOpenChange={setDrawerOpen}
        catalog={catalog}
        loading={catalogLoading}
        defaultDraft={defaultDraft}
        onCreated={(run) => {
          setDrawerOpen(false);
          setRunId(run.run_id);
        }}
      />
    </div>
  );
}

function LiveWorkspace({
  runId,
  onOpenDrawer,
}: {
  runId: string;
  onOpenDrawer: () => void;
}) {
  const runQuery = useRunQuery(runId, {
    retry: false,
    refetchInterval: (query) => {
      const data = query.state.data;
      return data && !isTerminalStatus(data.status) ? 1000 : false;
    },
  });
  const run = runQuery.data;
  const runsQuery = useRunsQuery({ limit: 50 }, { retry: false });
  const stream = useRunEventStream(runId, { runStatus: run?.status });

  const [lensChoice, setLensChoice] = useState<{
    system: string | null;
    suite: string | null;
    seed: number | null;
  } | null>(null);
  const [compareEnabled, setCompareEnabled] = useState(false);
  const [compareRunId, setCompareRunId] = useState<string | null>(null);

  const config = run?.config ?? null;
  const lensOptions = useMemo(() => lensOptionsFromConfig(config), [config]);
  const lens = useMemo(() => effectiveLens(config, lensChoice), [config, lensChoice]);

  const compareRunQuery = useRunQuery(compareEnabled ? compareRunId : null, {
    retry: false,
    refetchInterval: (query) => {
      const data = query.state.data;
      return data && !isTerminalStatus(data.status) ? 1000 : false;
    },
  });
  const compareRun = compareEnabled ? compareRunQuery.data : undefined;
  const compareStream = useRunEventStream(compareEnabled ? compareRunId : null, {
    runStatus: compareRun?.status,
  });
  const compareLens = useMemo(() => {
    if (!compareRun || !lens) {
      return null;
    }
    return effectiveLens(compareRun.config, { suite: lens.suite, seed: lens.seed });
  }, [compareRun, lens]);

  const lensEvents = useMemo(() => filterEventsByLens(stream.events, lens), [stream.events, lens]);
  const compareLensEvents = useMemo(
    () => (compareLens ? filterEventsByLens(compareStream.events, compareLens) : []),
    [compareStream.events, compareLens],
  );

  const timelineLength = compareEnabled
    ? Math.max(lensEvents.length, compareLensEvents.length)
    : lensEvents.length;
  const terminal =
    isTerminalStatus(run?.status) &&
    (!compareEnabled ||
      compareRunId === null ||
      isTerminalStatus(compareRunQuery.data?.status));

  usePlaybackTicker({ timelineLength, terminal });

  const cursor = usePlaybackStore((state) => state.cursor);
  const selectedNodeId = usePlaybackStore((state) => state.selectedNodeId);
  const selectedEdgeId = usePlaybackStore((state) => state.selectedEdgeId);
  const selectNode = usePlaybackStore((state) => state.selectNode);
  const selectEdge = usePlaybackStore((state) => state.selectEdge);
  const clearSelection = usePlaybackStore((state) => state.clearSelection);
  const setCursor = usePlaybackStore((state) => state.setCursor);
  const pause = usePlaybackStore((state) => state.pause);

  const revealed = useMemo(() => revealPrefix(lensEvents, cursor), [lensEvents, cursor]);
  const graph = useMemo(() => buildLiveGraph(revealed, lens), [revealed, lens]);
  const compareRevealed = useMemo(
    () => (compareEnabled ? revealPrefix(compareLensEvents, cursor) : []),
    [compareEnabled, compareLensEvents, cursor],
  );
  const compareGraph = useMemo(
    () => (compareEnabled && compareLens ? buildLiveGraph(compareRevealed, compareLens) : null),
    [compareEnabled, compareLens, compareRevealed],
  );

  const compareCandidates = useMemo(
    () => compatibleCompareRuns(run, runsQuery.data?.runs ?? []),
    [run, runsQuery.data],
  );

  const handleLensChange = (next: RunLens) => {
    pause();
    setCursor(0);
    setLensChoice(next);
  };

  if (runQuery.isPending) {
    return (
      <div className="rounded-lg border border-border/80 bg-card p-5">
        <LoadingState label="Loading run configuration…" rows={4} />
      </div>
    );
  }

  if (runQuery.isError || !run) {
    return (
      <ErrorState
        title="Run could not be loaded"
        error={runQuery.error}
        onRetry={() => void runQuery.refetch()}
      />
    );
  }

  const eventCount = lensEvents.length;
  const revealedCursor = Math.min(cursor, eventCount);
  const streamError = stream.status === "error" ? stream.error : null;

  return (
    <div className="space-y-3">
      <section className="flex flex-wrap items-center gap-x-3 gap-y-2 rounded-lg border border-border/80 bg-card px-3 py-2.5">
        <Badge
          variant="outline"
          className={cn("font-mono text-[10px] uppercase", STATUS_CLASS[run.status])}
          data-testid="live-run-status"
        >
          {run.status}
        </Badge>
        <span className="font-mono text-[11px] text-foreground" data-testid="live-run-id">
          {run.run_id}
        </span>
        <span className="min-w-0 flex-1 truncate text-[11px] text-muted-foreground">
          {describeConfigSummary(run.config)}
        </span>
        <GraphDecisionTicker graph={graph} />
        {!isTerminalStatus(run.status) ? (
          <div className="flex w-32 items-center gap-2">
            <Progress value={Math.round((run.progress ?? 0) * 100)} className="h-1.5" />
            <span className="font-mono text-[10px] tabular-nums text-muted-foreground">
              {Math.round((run.progress ?? 0) * 100)}%
            </span>
          </div>
        ) : null}
        {run.status === "failed" || run.status === "cancelled" ? (
          <Alert variant="destructive" className="w-full">
            <AlertTitle>Run {run.status}</AlertTitle>
            <AlertDescription>{run.error ?? "The harness reported a terminal failure."}</AlertDescription>
          </Alert>
        ) : null}
      </section>

      {streamError ? (
        <ErrorState
          title="Event stream interrupted"
          message={streamError}
          onRetry={stream.retry}
          retryLabel="Reconnect"
        />
      ) : null}

      <PlaybackControls
        events={lensEvents}
        lensOptions={lensOptions}
        lens={{ system: lens?.system ?? null, suite: lens?.suite ?? null, seed: lens?.seed ?? null }}
        onLensChange={handleLensChange}
        compareEnabled={compareEnabled}
        onCompareEnabledChange={(enabled) => {
          pause();
          setCompareEnabled(enabled);
          if (!enabled) {
            setCompareRunId(null);
          } else if (compareRunId === null && compareCandidates[0]) {
            setCompareRunId(compareCandidates[0].run_id);
          }
        }}
        compareRunId={compareRunId}
        compareCandidates={compareCandidates}
        onCompareRunChange={(nextRunId) => {
          pause();
          setCursor(0);
          setCompareRunId(nextRunId);
        }}
        totalRawEvents={stream.events.length}
      />

      <div
        className={cn(
          "grid gap-3",
          compareEnabled && compareRunId ? "xl:grid-cols-2" : "grid-cols-1",
        )}
      >
        <div className="min-w-0 space-y-1.5">
          {compareEnabled && compareRunId ? (
            <p className="px-0.5 font-mono text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
              Primary · {run.config.systems.join(", ")}
            </p>
          ) : null}
          <DelegationGraph
            graph={graph}
            selectedNodeId={selectedNodeId}
            selectedEdgeId={selectedEdgeId}
            onSelectNode={(nodeId) => selectNode(nodeId)}
            onSelectEdge={(edgeId) => selectEdge(edgeId)}
            title={compareEnabled ? "Primary simulation" : "Delegation graph"}
            emptyHint={
              stream.status === "connecting" || stream.status === "open"
                ? isTerminalStatus(run.status)
                  ? "This run recorded no events in the selected lens."
                  : "Waiting for the first harness events…"
                : "No events revealed yet. Check the event stream or press Play."
            }
          />
        </div>

        {compareEnabled ? (
          <div className="min-w-0 space-y-1.5">
            <p className="px-0.5 font-mono text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
              Compare · {compareRun?.config.systems.join(", ") ?? "select a compatible run"}
            </p>
            {compareRunId === null ? (
              <div className="flex min-h-[420px] items-center justify-center rounded-lg border border-dashed border-border bg-muted/20 px-4 text-center text-xs text-muted-foreground">
                <span className="flex items-center gap-2">
                  <Columns2 className="size-3.5" aria-hidden="true" />
                  Pick a compatible run (same workload, suite, seed and attack toggles) to compare
                  side by side.
                </span>
              </div>
            ) : compareRunQuery.isError ? (
              <ErrorState
                title="Compare run unavailable"
                error={compareRunQuery.error}
                onRetry={() => void compareRunQuery.refetch()}
              />
            ) : !compareGraph || !compareRun ? (
              <div className="rounded-lg border border-border/80 bg-card p-5">
                <LoadingState label="Loading compare run events…" rows={4} />
              </div>
            ) : (
              <DelegationGraph
                graph={compareGraph}
                selectedNodeId={selectedNodeId}
                selectedEdgeId={selectedEdgeId}
                onSelectNode={(nodeId) => selectNode(nodeId)}
                onSelectEdge={(edgeId) => selectEdge(edgeId)}
                title="Compare simulation"
                emptyHint="Waiting for compare-run events in the selected lens…"
              />
            )}
          </div>
        ) : null}
      </div>

      <div className="grid gap-3 xl:grid-cols-[minmax(0,1fr)_320px]">
        <div className="min-w-0">
          <EventLog
            events={revealed}
            revealedCount={revealedCursor}
            totalLensCount={lensEvents.length}
          />
        </div>
        <aside className="rounded-lg border border-border/80 bg-card p-3">
          <h3 className="font-mono text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
            Selection
          </h3>
          {selectedNodeId || selectedEdgeId ? (
            <div className="mt-2 space-y-2 text-xs">
              <p className="text-muted-foreground">
                {selectedNodeId ? "Node" : "Edge"}{" "}
                <span className="font-mono text-foreground">{selectedNodeId ?? selectedEdgeId}</span>{" "}
                is open in the inspector sheet.
              </p>
              <Button type="button" variant="outline" size="sm" onClick={clearSelection}>
                Clear selection
              </Button>
            </div>
          ) : (
            <p className="mt-2 text-xs leading-relaxed text-muted-foreground">
              Select a node or edge in the graph (or its accessible list view) to inspect token
              links, scope narrowing and the latest gateway decisions.
            </p>
          )}
          <div className="mt-3 border-t border-border/60 pt-3">
            <h4 className="font-mono text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
              Chain links in graph
            </h4>
            <p className="mt-1.5 break-words font-mono text-[10px] leading-relaxed text-muted-foreground">
              {graph.decisions.length > 0
                ? describeChainLinks(
                    graph,
                    graph.decisions[graph.decisions.length - 1]?.chainLinkIds ?? [],
                  ).join(" → ") || "No chain ids on the latest decision."
                : "No decisions revealed yet."}
            </p>
          </div>
          <div className="mt-3">
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="h-7 px-2 text-[11px]"
              onClick={onOpenDrawer}
            >
              <ShieldPlus className="size-3.5" aria-hidden="true" />
              New run
            </Button>
          </div>
        </aside>
      </div>

      <p className="font-mono text-[10px] text-muted-foreground">
        SIMULATED · keys live in memory, not production · events replay from the run store over
        SSE. Next denial cursor:{" "}
        {findNextDenialCursor(lensEvents, revealedCursor) ?? "—"} · denials:{" "}
        {listDenials(lensEvents).length}
      </p>

      <EntityDetailsSheet
        graph={graph}
        secondaryGraph={compareGraph}
        selectedNodeId={selectedNodeId}
        selectedEdgeId={selectedEdgeId}
        onClose={clearSelection}
      />
    </div>
  );
}
