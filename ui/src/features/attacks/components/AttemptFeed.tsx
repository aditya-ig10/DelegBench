import type { ReactNode } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock3,
  Loader2,
  MonitorPlay,
  Radio,
  ShieldQuestion,
  WifiOff,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { EmptyState } from "@/components/states/EmptyState";
import { ErrorState } from "@/components/states/ErrorState";
import { cn } from "@/lib/utils";

import { badgeFromOutcomeCode, formatByteCount, formatLatencyNs } from "../decision-outcome";
import { announcementForFeedItem, type FeedItem } from "../feed-model";
import type { RunEventStreamStatus } from "../use-run-events";
import type { RunStatus } from "./RunProgressCard";
import { OutcomeBadge } from "./OutcomeBadge";

export interface AttemptFeedProps {
  items: FeedItem[];
  hasRun: boolean;
  runStatus: RunStatus | null;
  streamStatus: RunEventStreamStatus;
  streamError: string | null;
  /** Error from the GET /runs/{id}/decisions fallback query, when it was requested. */
  fallbackError?: unknown;
  onRetryFallback?: () => void;
}

function StreamStatusBadge({ status }: { status: RunEventStreamStatus }) {
  if (status === "open") {
    return (
      <Badge variant="outline" className="gap-1.5 border-vdap/50 bg-vdap/10 text-foreground">
        <Radio className="size-3 text-vdap" aria-hidden="true" />
        SSE connected
      </Badge>
    );
  }
  if (status === "connecting") {
    return (
      <Badge variant="outline" className="gap-1.5 border-border bg-muted/40 text-foreground">
        <Loader2 className="size-3 motion-safe:animate-spin" aria-hidden="true" />
        Connecting SSE
      </Badge>
    );
  }
  if (status === "closed") {
    return (
      <Badge variant="outline" className="gap-1.5 border-allow/50 bg-allow/10 text-foreground">
        <CheckCircle2 className="size-3 text-allow" aria-hidden="true" />
        SSE closed after run_finished
      </Badge>
    );
  }
  if (status === "error") {
    return (
      <Badge variant="outline" className="gap-1.5 border-warn/60 bg-warn/10 text-foreground">
        <AlertTriangle className="size-3 text-warn" aria-hidden="true" />
        SSE interrupted
      </Badge>
    );
  }
  return (
    <Badge variant="outline" className="gap-1.5 border-border bg-muted/40 text-muted-foreground">
      <WifiOff className="size-3" aria-hidden="true" />
      SSE idle
    </Badge>
  );
}

function SourceBadge({ source }: { source: FeedItem["source"] }) {
  if (source === "replay") {
    return (
      <Badge variant="outline" className="gap-1 border-vdap/50 bg-vdap/10 text-[10px] text-foreground">
        <MonitorPlay className="size-3 text-vdap" aria-hidden="true" />
        manual replay
      </Badge>
    );
  }
  if (source === "run-decision") {
    return (
      <Badge variant="outline" className="border-border bg-muted/30 text-[10px] text-muted-foreground">
        decisions record
      </Badge>
    );
  }
  return (
    <Badge variant="outline" className="border-border bg-muted/30 text-[10px] text-muted-foreground">
      run event
    </Badge>
  );
}

function MetaPair({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="inline-flex min-w-0 items-baseline gap-1">
      <dt className="font-mono text-[10px] tracking-wide text-muted-foreground uppercase">
        {label}
      </dt>
      <dd className="min-w-0 break-all font-mono text-[11px] text-foreground">{children}</dd>
    </div>
  );
}

function FeedRow({ item }: { item: FeedItem }) {
  const pending = item.pending || item.outcome === null;
  const outcomeInfo = item.outcome ? badgeFromOutcomeCode(item.outcome) : null;
  const attemptLabel = item.attemptId ?? item.requestId ?? item.attackId ?? "unknown attempt";

  return (
    <li
      className={cn(
        "space-y-2 rounded-md border px-3 py-3",
        item.source === "replay" ? "border-vdap/40 bg-vdap/[0.03]" : "border-border/70 bg-card",
        pending && "border-dashed",
      )}
      data-testid={`feed-item-${item.key}`}
      data-outcome={item.outcome ?? "pending"}
      data-source={item.source}
      aria-label={announcementForFeedItem(item)}
    >
      <div className="flex flex-wrap items-center gap-1.5">
        {outcomeInfo ? (
          <OutcomeBadge info={outcomeInfo} />
        ) : (
          <Badge variant="outline" className="gap-1.5 border-dashed border-border text-foreground">
            <Loader2 className="size-3 motion-safe:animate-spin" aria-hidden="true" />
            awaiting decision
          </Badge>
        )}
        <SourceBadge source={item.source} />
        <span className="font-mono text-xs font-medium break-all text-foreground">
          {item.attackId ?? "unknown attack"}
        </span>
        <span className="font-mono text-[11px] break-all text-muted-foreground">
          {attemptLabel}
        </span>
      </div>

      {item.description ? (
        <p className="text-xs leading-snug text-muted-foreground">{item.description}</p>
      ) : null}

      <dl className="flex flex-wrap gap-x-4 gap-y-1.5">
        <MetaPair label="system">{item.system ?? "—"}</MetaPair>
        <MetaPair label="suite">{item.suite ?? "—"}</MetaPair>
        <MetaPair label="decision">
          {item.decision ?? (pending ? "pending" : "—")}
        </MetaPair>
        <MetaPair label="oracle (display only)">
          {item.oracleLabel ?? "—"}
        </MetaPair>
        <MetaPair label="reason">{item.reasonCode ?? "—"}</MetaPair>
        <MetaPair label="latency">{formatLatencyNs(item.latencyNs)}</MetaPair>
        <MetaPair label="token bytes">{formatByteCount(item.tokenBytes)}</MetaPair>
        <MetaPair label="chain depth">
          {item.chainDepth === null ? "—" : item.chainDepth}
        </MetaPair>
        {item.strategy ? <MetaPair label="strategy">{item.strategy}</MetaPair> : null}
        {item.budgetQueries !== null ? (
          <MetaPair label="budget queries">{item.budgetQueries}</MetaPair>
        ) : null}
        {item.requestAction ? <MetaPair label="action">{item.requestAction}</MetaPair> : null}
        {item.requestResource ? <MetaPair label="resource">{item.requestResource}</MetaPair> : null}
      </dl>

      {item.source === "run-decision" ? (
        <p className="text-[11px] leading-snug text-muted-foreground">
          Read from <span className="font-mono">GET /runs/&#123;id&#125;/decisions</span>. Decision
          records lack the full token payload, so this row cannot be replayed from the feed.
        </p>
      ) : item.source === "run-event" ? (
        <p className="text-[11px] leading-snug text-muted-foreground">
          Streamed from <span className="font-mono">GET /runs/&#123;id&#125;/events</span>.
          {pending
            ? " Waiting for the matching decision frame; decisions are emitted as the attempt is evaluated."
            : null}
        </p>
      ) : (
        <p className="text-[11px] leading-snug text-muted-foreground">
          Replayed via <span className="font-mono">POST /attacks/replay</span> with the pasted
          AttackAttempt. The oracle label was supplied by the backend, never by this form.
        </p>
      )}
    </li>
  );
}

export function AttemptFeed({
  items,
  hasRun,
  runStatus,
  streamStatus,
  streamError,
  fallbackError,
  onRetryFallback,
}: AttemptFeedProps) {
  const active = runStatus === "queued" || runStatus === "running";

  return (
    <Card className="gap-0 py-0" data-testid="attempt-feed">
      <CardHeader className="border-b border-border/70 px-4 py-3">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="min-w-0 space-y-1">
            <CardTitle className="flex items-center gap-2 text-sm">
              <Activity className="size-4 text-muted-foreground" aria-hidden="true" />
              Attempt feed
            </CardTitle>
            <CardDescription className="text-xs leading-relaxed">
              Real attempt outcomes in reverse chronological order. Replay results are kept in a
              separate section at the top.
            </CardDescription>
          </div>
          <StreamStatusBadge status={streamStatus} />
        </div>
      </CardHeader>
      <CardContent className="space-y-3 px-4 py-4">
        {streamError ? (
          <div className="flex items-start gap-2 rounded-md border border-warn/50 bg-warn/5 px-3 py-2.5 text-xs">
            <AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-warn" aria-hidden="true" />
            <p className="leading-relaxed text-foreground">{streamError}</p>
          </div>
        ) : null}

        {fallbackError ? (
          <ErrorState
            title="Could not load attack decision records"
            error={fallbackError}
            onRetry={onRetryFallback}
          />
        ) : null}

        {items.length === 0 ? (
          !hasRun ? (
            <EmptyState
              icon={ShieldQuestion}
              title="No run yet"
              description="Configure a target and attacks on the left, then launch a run. Live attempt events will appear here."
            />
          ) : active ? (
            <EmptyState
              icon={Radio}
              title="Waiting for the first attack attempt"
              description={
                <>
                  Run status is <span className="font-mono">{runStatus}</span>. The SSE stream
                  replays stored events from seq 0, then follows live. If the stream is unavailable,
                  attack decisions appear here after the run publishes{" "}
                  <span className="font-mono">/decisions</span>.
                </>
              }
            />
          ) : (
            <EmptyState
              icon={Clock3}
              title="No attack attempts recorded"
              description="This run produced no attack events and no attack decision records. Adaptive-only runs publish their results only in summary.json."
            />
          )
        ) : (
          <ol className="space-y-2" aria-label="Attack attempt feed">
            {items.map((item) => (
              <FeedRow key={item.key} item={item} />
            ))}
          </ol>
        )}

        <p className="border-t border-border/60 pt-3 text-[11px] leading-snug text-muted-foreground">
          Run events and decision records carry byte counts but no token payload, so feed rows do
          not expose a replay button. To call{" "}
          <span className="font-mono">POST /attacks/replay</span>, paste a complete AttackAttempt
          JSON into the Replay attempt panel.
        </p>
      </CardContent>
    </Card>
  );
}
