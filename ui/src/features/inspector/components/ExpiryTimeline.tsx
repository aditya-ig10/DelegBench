import { AlertTriangle, CircleDot, CircleHelp, Clock3 } from "lucide-react";
import type { LucideIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { EmptyState } from "@/components/states/EmptyState";
import { cn } from "@/lib/utils";

import { formatSimSeconds } from "../format";
import type { ExpiryTimelineModel, ExpiryTimelineRow, ExpiryWindowStatus } from "../types";

export interface ExpiryTimelineProps {
  model: ExpiryTimelineModel;
}

const STATUS_META: Record<
  ExpiryWindowStatus,
  { label: string; icon: LucideIcon; iconClass: string }
> = {
  window: { label: "window", icon: Clock3, iconClass: "text-muted-foreground" },
  point: { label: "single timestamp", icon: CircleDot, iconClass: "text-muted-foreground" },
  inverted: { label: "inverted window", icon: AlertTriangle, iconClass: "text-deny" },
  missing: { label: "no timestamps", icon: CircleHelp, iconClass: "text-muted-foreground" },
};

function describeRow(row: ExpiryTimelineRow): string {
  const parts = [
    `Link ${row.index}`,
    STATUS_META[row.status].label,
    `not before ${formatSimSeconds(row.notBefore)}`,
    `expires at ${formatSimSeconds(row.expiresAt)}`,
  ];
  if (row.duration !== null) {
    parts.push(`duration ${formatSimSeconds(row.duration)}`);
  }
  if (row.failing) {
    parts.push("failing link");
  }
  if (row.expiryWidened) {
    parts.push("expiry widened beyond parent");
  }
  return parts.join(", ");
}

function TimelineRow({ row }: { row: ExpiryTimelineRow }) {
  const meta = STATUS_META[row.status];
  const StatusIcon = meta.icon;
  const barClass = row.failing
    ? "border-deny/70 bg-deny/55"
    : row.expiryWidened
      ? "border-warn/70 bg-warn/60"
      : "border-vdap/60 bg-vdap/45";

  return (
    <li
      className="space-y-1.5"
      data-testid={`expiry-row-${row.index}`}
      data-status={row.status}
    >
      <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-1 text-[11px]">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="font-mono font-medium text-foreground">Link {row.index}</span>
          <span className="inline-flex items-center gap-1 text-muted-foreground">
            <StatusIcon className={cn("size-3", meta.iconClass)} aria-hidden="true" />
            {meta.label}
          </span>
          {row.failing ? (
            <Badge
              variant="outline"
              className="gap-1 border-deny/50 bg-deny/10 text-[10px] text-foreground"
            >
              <AlertTriangle className="size-3 text-deny" aria-hidden="true" />
              failing
            </Badge>
          ) : null}
          {row.expiryWidened ? (
            <Badge
              variant="outline"
              className="gap-1 border-warn/50 bg-warn/10 text-[10px] text-foreground"
            >
              <Clock3 className="size-3 text-warn" aria-hidden="true" />
              expiry widened
            </Badge>
          ) : null}
        </div>
        <span className="font-mono tabular-nums text-muted-foreground">
          {formatSimSeconds(row.notBefore)} → {formatSimSeconds(row.expiresAt)}
          {row.duration !== null ? ` · ${formatSimSeconds(row.duration)}` : ""}
        </span>
      </div>

      <div
        className="relative h-5 w-full overflow-hidden rounded-sm border border-border/60 bg-muted/30"
        role="img"
        aria-label={describeRow(row)}
      >
        {row.status === "missing" || row.startPct === null ? (
          <span className="absolute inset-0 flex items-center justify-center text-[10px] text-muted-foreground">
            no timestamps reported
          </span>
        ) : row.status === "point" ? (
          <span
            className={cn(
              "absolute top-0 bottom-0 w-[2px] min-w-[2px] border-l",
              barClass,
            )}
            style={{ left: `calc(${row.startPct}% - 1px)` }}
          />
        ) : (
          <span
            className={cn("absolute top-0 bottom-0 rounded-[2px] border", barClass)}
            style={{
              left: `${row.startPct}%`,
              width: `${Math.max(row.widthPct ?? 0, row.status === "inverted" ? 0.5 : 1)}%`,
            }}
          />
        )}
      </div>
    </li>
  );
}

export function ExpiryTimeline({ model }: ExpiryTimelineProps) {
  return (
    <Card className="gap-0 py-0" data-testid="expiry-timeline">
      <CardHeader className="border-b border-border/70 px-4 py-3">
        <CardTitle className="flex items-center gap-2 text-sm">
          <Clock3 className="size-4 text-muted-foreground" aria-hidden="true" />
          Expiry timeline
        </CardTitle>
        <CardDescription className="text-xs leading-relaxed">
          Each bar spans the adapter-reported validity window along this chain&apos;s own
          simulated-time axis. Values are simulated seconds, not wall-clock dates.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3 px-4 py-4">
        {!model.hasTimestamps ? (
          <EmptyState
            icon={CircleHelp}
            title="No expiry timestamps reported"
            description="None of the returned links included not_before or expires_at, so there is no timeline to draw."
          />
        ) : (
          <>
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[11px] text-muted-foreground">
              <span className="inline-flex items-center gap-1.5">
                <span
                  aria-hidden="true"
                  className="inline-block h-2.5 w-4 rounded-sm border border-vdap/60 bg-vdap/45"
                />
                reported validity window
              </span>
              <span className="inline-flex items-center gap-1.5">
                <AlertTriangle className="size-3 text-deny" aria-hidden="true" />
                failing link
              </span>
              <span className="inline-flex items-center gap-1.5">
                <Clock3 className="size-3 text-warn" aria-hidden="true" />
                expiry widened beyond parent
              </span>
            </div>
            <ol className="space-y-3.5" aria-label="Expiry windows by chain link">
              {model.rows.map((row) => (
                <TimelineRow key={row.index} row={row} />
              ))}
            </ol>
            <div className="flex items-center justify-between border-t border-border/50 pt-1.5 font-mono text-[10px] tabular-nums text-muted-foreground">
              <span>{formatSimSeconds(model.min)}</span>
              <span className="font-sans tracking-wide uppercase">simulated time axis</span>
              <span>{formatSimSeconds(model.max)}</span>
            </div>
          </>
        )}
        <footer
          className="border-t border-border/60 pt-2.5 text-[11px] leading-snug text-muted-foreground"
          data-testid="provenance-footer"
        >
          Source: <span className="font-mono">POST /tokens/inspect</span> · timestamps from adapter
          <span className="font-mono"> deserialize()</span> · no run id, seed, or commit is attached
          to a single-token inspection request.
        </footer>
      </CardContent>
    </Card>
  );
}
