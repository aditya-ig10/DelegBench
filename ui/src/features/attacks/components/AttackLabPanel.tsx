import { useCallback, useMemo, useRef, useState } from "react";
import { History, RefreshCw, ShieldQuestion } from "lucide-react";

import type { RunInfo } from "@/api/client";
import {
  useAttacksQuery,
  useCreateRunMutation,
  usePqcSuitesQuery,
  useProtocolsQuery,
  useRunDecisionsQuery,
  useRunQuery,
  useRunSummaryQuery,
  useRunsQuery,
} from "@/api/hooks";
import { EmptyState } from "@/components/states/EmptyState";
import { ErrorState } from "@/components/states/ErrorState";
import { LoadingState } from "@/components/states/LoadingState";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

import {
  ATTACK_POLL_INTERVAL_MS,
  DECISIONS_PAGE_SIZE,
  DEFAULT_BUDGET,
  KNOWN_SUITE_IDS,
  buildAttackRunConfig,
  validateAttackDraft,
  type AttackCatalog,
  type AttackLabDraft,
} from "../attack-config";
import { badgeFromOutcomeCode } from "../decision-outcome";
import {
  announcementForFeedItem,
  applyRunEventToFeed,
  createReplayKey,
  decisionFeedItems,
  mergeFeedItems,
  replayFeedItem,
  resolveOutcome,
  type FeedItem,
  type RunEvent,
} from "../feed-model";
import { useRunEvents } from "../use-run-events";
import { AdaptiveCurveCard } from "./AdaptiveCurveCard";
import { AttackConfigPanel } from "./AttackConfigPanel";
import { AttemptFeed } from "./AttemptFeed";
import { ReplayAttemptPanel, type ReplaySuccessPayload } from "./ReplayAttemptPanel";
import { RunProgressCard } from "./RunProgressCard";

const DEFAULT_DRAFT: AttackLabDraft = {
  system: "",
  suite: "ed25519",
  selectionMode: "selected",
  selectionKind: "class",
  selectedClasses: ["scope_widening"],
  selectedAttacks: [],
  includeAdaptive: true,
  budgetInput: String(DEFAULT_BUDGET),
};

function isTerminalStatus(status: RunInfo["status"] | null | undefined): boolean {
  return status === "completed" || status === "failed" || status === "cancelled";
}

export function AttackLabPanel() {
  const protocolsQuery = useProtocolsQuery();
  const attacksQuery = useAttacksQuery();
  const suitesQuery = usePqcSuitesQuery();
  const runsQuery = useRunsQuery({ limit: 25 });
  const createRun = useCreateRunMutation();

  const [draft, setDraft] = useState<AttackLabDraft>(DEFAULT_DRAFT);
  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);
  const [watching, setWatching] = useState(true);
  const [eventItems, setEventItems] = useState<FeedItem[]>([]);
  const [replayItems, setReplayItems] = useState<FeedItem[]>([]);
  const [liveMessage, setLiveMessage] = useState("");
  const replaySequence = useRef(0);

  const protocols = useMemo(() => protocolsQuery.data?.protocols ?? [], [protocolsQuery.data]);
  const attacks = attacksQuery.data?.attacks ?? [];
  const systems = useMemo(() => protocols.map((protocol) => protocol.name), [protocols]);

  const suites = useMemo(() => {
    const fromApi = (suitesQuery.data?.suites ?? [])
      .filter((suite) => suite.available)
      .map((suite) => suite.suite_id);
    if (fromApi.length > 0) {
      return fromApi;
    }
    if (suitesQuery.data) {
      const all = suitesQuery.data.suites.map((suite) => suite.suite_id);
      if (all.length > 0) {
        return all;
      }
    }
    return [...KNOWN_SUITE_IDS];
  }, [suitesQuery.data]);

  const catalog = useMemo<AttackCatalog | undefined>(() => {
    if (!attacksQuery.data) {
      return undefined;
    }
    return {
      classIds: attacksQuery.data.class_ids,
      attacks: attacksQuery.data.attacks,
      systems: protocolsQuery.data ? systems : undefined,
    };
  }, [attacksQuery.data, protocolsQuery.data, systems]);

  // Derive a valid system/suite from loaded options instead of syncing via effects.
  const effectiveDraft = useMemo<AttackLabDraft>(() => {
    const system =
      draft.system && (systems.length === 0 || systems.includes(draft.system))
        ? draft.system
        : systems.includes("vdap")
          ? "vdap"
          : (systems[0] ?? draft.system);
    const suite =
      draft.suite && (suites.length === 0 || suites.includes(draft.suite))
        ? draft.suite
        : (suites[0] ?? draft.suite);
    return system === draft.system && suite === draft.suite
      ? draft
      : { ...draft, system, suite };
  }, [draft, systems, suites]);

  const validationErrors = useMemo(
    () => validateAttackDraft(effectiveDraft, catalog),
    [effectiveDraft, catalog],
  );

  const updateDraft = useCallback((patch: Partial<AttackLabDraft>) => {
    setDraft((previous) => ({ ...previous, ...patch }));
  }, []);

  const resetFeedState = useCallback(() => {
    replaySequence.current = 0;
    setEventItems([]);
    setReplayItems([]);
    setLiveMessage("");
  }, []);

  const selectRun = useCallback(
    (runId: string | null, options: { watching?: boolean } = {}) => {
      resetFeedState();
      setSelectedRunId(runId);
      setWatching(options.watching ?? true);
    },
    [resetFeedState],
  );

  const handleLaunch = useCallback(() => {
    if (validationErrors.length > 0) {
      return;
    }
    let config;
    try {
      config = buildAttackRunConfig(effectiveDraft);
    } catch {
      return;
    }
    createRun.mutate(config, {
      onSuccess: (info) => {
        selectRun(info.run_id);
      },
    });
  }, [createRun, effectiveDraft, selectRun, validationErrors]);

  const runQuery = useRunQuery(selectedRunId, {
    refetchInterval: (query) => {
      if (!watching) {
        return false;
      }
      const data = query.state.data as RunInfo | undefined;
      if (data && isTerminalStatus(data.status)) {
        return false;
      }
      return ATTACK_POLL_INTERVAL_MS;
    },
  });
  const run = runQuery.data ?? null;
  const runStatus = run?.status ?? null;
  const terminal = isTerminalStatus(runStatus);
  const hasRun = Boolean(selectedRunId);

  const handleRunEvent = useCallback((event: RunEvent) => {
    setEventItems((previous) => applyRunEventToFeed(previous, event));
    if (event.type !== "decision") {
      return;
    }
    const payload = event.payload;
    const attackId = typeof payload.attack_id === "string" ? payload.attack_id : null;
    if (!attackId) {
      return;
    }
    const outcome = resolveOutcome(payload);
    if (!outcome) {
      return;
    }
    const badge = badgeFromOutcomeCode(outcome);
    const reason = typeof payload.reason_code === "string" ? ` · reason ${payload.reason_code}` : "";
    setLiveMessage(`Outcome update: ${attackId} ${badge.label} (${badge.code})${reason}.`);
  }, []);

  const stream = useRunEvents({
    runId: selectedRunId,
    enabled: Boolean(selectedRunId) && !runQuery.isError,
    terminal,
    onEvent: handleRunEvent,
  });

  const summaryQuery = useRunSummaryQuery(selectedRunId, {
    enabled: Boolean(selectedRunId) && runStatus === "completed",
    retry: false,
  });

  const decisionsQuery = useRunDecisionsQuery(
    selectedRunId,
    { limit: DECISIONS_PAGE_SIZE },
    {
      enabled: Boolean(selectedRunId) && runStatus === "completed",
      retry: false,
    },
  );

  const decisionItems = useMemo(
    () => decisionFeedItems(decisionsQuery.data?.items ?? []),
    [decisionsQuery.data],
  );

  const feedItems = useMemo(
    () => mergeFeedItems({ eventItems, decisionItems, replayItems }),
    [eventItems, decisionItems, replayItems],
  );

  const fallbackAnnouncement =
    decisionItems.length > 0 && eventItems.length === 0
      ? `${decisionItems.length} attack decision${decisionItems.length === 1 ? "" : "s"} loaded from decision records.`
      : "";
  const liveRegionText = liveMessage || fallbackAnnouncement;

  const handleReplaySuccess = useCallback((payload: ReplaySuccessPayload) => {
    const sequence = replaySequence.current;
    replaySequence.current += 1;
    const item = replayFeedItem({
      attempt: payload.attempt,
      response: payload.response,
      system: payload.system,
      suite: payload.suite,
      key: createReplayKey(payload.attempt.attempt_id, sequence),
      order: sequence,
    });
    setReplayItems((previous) => [item, ...previous]);
    setLiveMessage(announcementForFeedItem(item));
  }, []);

  const recordedRuns = runsQuery.data?.runs ?? [];
  const selectedRunInList = recordedRuns.some((item) => item.run_id === selectedRunId);
  const selectedRunLabel = run?.run_id ?? selectedRunId;

  return (
    <div className="space-y-4">
      <p className="sr-only" role="status" aria-live="polite" aria-atomic="true" data-testid="attack-live-announcer">
        {liveRegionText}
      </p>

      <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,360px)_minmax(0,1fr)]">
        <AttackConfigPanel
          protocols={protocols}
          protocolsLoading={protocolsQuery.isLoading}
          protocolsError={protocolsQuery.error}
          onRetryProtocols={() => {
            void protocolsQuery.refetch();
          }}
          suites={suites}
          attacks={attacks}
          attacksLoading={attacksQuery.isLoading}
          attacksError={attacksQuery.error}
          onRetryAttacks={() => {
            void attacksQuery.refetch();
          }}
          draft={effectiveDraft}
          onChange={updateDraft}
          validationErrors={validationErrors}
          onLaunch={handleLaunch}
          launching={createRun.isPending}
          launchError={createRun.error}
        />

        <div className="min-w-0 space-y-4 xl:sticky xl:top-20 xl:max-h-[calc(100vh-6rem)] xl:overflow-y-auto xl:pr-1">
          <Card className="gap-0 py-0">
            <CardHeader className="border-b border-border/70 px-4 py-3">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="min-w-0 space-y-1">
                  <CardTitle className="flex items-center gap-2 text-sm">
                    <History className="size-4 text-muted-foreground" aria-hidden="true" />
                    Run workspace
                  </CardTitle>
                  <CardDescription className="text-xs leading-relaxed">
                    Launch a new quick run on the left, or attach to a recorded run below. Metrics
                    come only from the selected run&apos;s API records.
                  </CardDescription>
                </div>
                {run ? (
                  <Badge variant="outline" className="font-mono text-[10px]">
                    {run.status}
                  </Badge>
                ) : null}
              </div>
            </CardHeader>
            <CardContent className="space-y-3 px-4 py-3">
              <div className="flex flex-col gap-1.5 sm:flex-row sm:items-center sm:gap-3">
                <label
                  htmlFor="recorded-run-select"
                  className="shrink-0 text-xs font-medium text-foreground"
                >
                  Recorded run
                </label>
                <Select
                  value={selectedRunId ?? undefined}
                  onValueChange={(value) => {
                    if (value) {
                      selectRun(value);
                    }
                  }}
                >
                  <SelectTrigger
                    id="recorded-run-select"
                    className="min-w-0 flex-1 font-mono text-xs"
                    disabled={runsQuery.isLoading && recordedRuns.length === 0}
                    data-testid="recorded-run-select"
                  >
                    <SelectValue
                      placeholder={
                        runsQuery.isLoading
                          ? "Loading runs…"
                          : recordedRuns.length === 0
                            ? "No recorded runs yet"
                            : "Select a recorded run"
                      }
                    />
                  </SelectTrigger>
                  <SelectContent>
                    {selectedRunId && !selectedRunInList ? (
                      <SelectItem value={selectedRunId} className="font-mono text-xs">
                        {selectedRunId}
                      </SelectItem>
                    ) : null}
                    {recordedRuns.map((item) => (
                      <SelectItem key={item.run_id} value={item.run_id} className="font-mono text-xs">
                        {item.run_id} · {item.status}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                {selectedRunId ? (
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    className="h-8 shrink-0 text-[11px]"
                    onClick={() => {
                      selectRun(null, { watching: false });
                    }}
                  >
                    Detach
                  </Button>
                ) : null}
              </div>
              {runsQuery.error ? (
                <ErrorState
                  title="Could not list recorded runs"
                  error={runsQuery.error}
                  onRetry={() => {
                    void runsQuery.refetch();
                  }}
                />
              ) : null}
              {selectedRunLabel ? (
                <p className="font-mono text-[11px] break-all text-muted-foreground">
                  Active run: <span className="text-foreground">{selectedRunLabel}</span>
                </p>
              ) : null}
            </CardContent>
          </Card>

          {selectedRunId && runQuery.isLoading && !run ? (
            <Card className="px-4 py-4">
              <LoadingState label="Loading run status…" rows={2} />
            </Card>
          ) : null}

          {selectedRunId && runQuery.error && !run ? (
            <ErrorState
              title="Could not load the selected run"
              error={runQuery.error}
              onRetry={() => {
                void runQuery.refetch();
              }}
            />
          ) : null}

          {run ? (
            <RunProgressCard
              run={run}
              watching={watching}
              onToggleWatching={() => setWatching((value) => !value)}
            />
          ) : null}

          <AdaptiveCurveCard
            summary={summaryQuery.data}
            summaryLoading={summaryQuery.isLoading || summaryQuery.isFetching}
            summaryError={summaryQuery.error}
            onRetrySummary={() => {
              void summaryQuery.refetch();
            }}
            runStatus={runStatus}
            system={run?.config.systems[0] ?? effectiveDraft.system}
            suite={run?.config.suites[0] ?? effectiveDraft.suite}
          />

          {selectedRunId && runStatus === "completed" && decisionsQuery.isLoading ? (
            <Card className="px-4 py-4">
              <LoadingState label="Loading attack decision records…" rows={2} />
            </Card>
          ) : null}

          <AttemptFeed
            items={feedItems}
            hasRun={hasRun}
            runStatus={runStatus}
            streamStatus={stream.status}
            streamError={stream.error}
            fallbackError={runStatus === "completed" ? decisionsQuery.error : undefined}
            onRetryFallback={() => {
              void decisionsQuery.refetch();
            }}
          />

          {selectedRunId ? (
            <div className="flex flex-wrap items-center gap-2 text-[11px] text-muted-foreground">
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-7 text-[11px]"
                onClick={() => {
                  void runQuery.refetch();
                }}
              >
                <RefreshCw className="size-3" aria-hidden="true" />
                Refresh run status
              </Button>
              {stream.eventCount > 0 ? (
                <span>
                  SSE frames received:{" "}
                  <span className="font-mono text-foreground">{stream.eventCount}</span>
                </span>
              ) : null}
              {terminal ? <span>Run is terminal; status polling stopped.</span> : null}
            </div>
          ) : (
            <EmptyState
              icon={ShieldQuestion}
              title="No run selected"
              description="Launch a configured attack run or choose a recorded run to load its progress, adaptive curve and attempt feed."
            />
          )}

          <ReplayAttemptPanel onReplaySuccess={handleReplaySuccess} />
        </div>
      </div>
    </div>
  );
}
