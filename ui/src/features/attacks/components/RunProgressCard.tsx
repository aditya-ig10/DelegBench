import {
  Ban,
  CheckCircle2,
  Clock3,
  Loader2,
  Pause,
  Play,
  ShieldAlert,
  XCircle,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { cn } from "@/lib/utils";

import type { AttackRunConfig } from "../types";

export type RunStatus = "queued" | "running" | "completed" | "failed" | "cancelled";

export interface RunProgressRun {
  run_id: string;
  status: RunStatus;
  progress: number;
  error?: string | null;
  config: AttackRunConfig;
}

export interface RunProgressCardProps {
  run: RunProgressRun;
  watching: boolean;
  onToggleWatching: () => void;
}

const STATUS_STYLE: Record<
  RunStatus,
  { label: string; icon: LucideIcon; badgeClassName: string; iconClassName: string }
> = {
  queued: {
    label: "queued",
    icon: Clock3,
    badgeClassName: "border-border bg-muted/50 text-foreground",
    iconClassName: "text-muted-foreground",
  },
  running: {
    label: "running",
    icon: Loader2,
    badgeClassName: "border-vdap/50 bg-vdap/10 text-foreground",
    iconClassName: "text-vdap motion-safe:animate-spin",
  },
  completed: {
    label: "completed",
    icon: CheckCircle2,
    badgeClassName: "border-allow/50 bg-allow/10 text-foreground",
    iconClassName: "text-allow",
  },
  failed: {
    label: "failed",
    icon: XCircle,
    badgeClassName: "border-deny/60 bg-deny/10 text-foreground",
    iconClassName: "text-deny",
  },
  cancelled: {
    label: "cancelled",
    icon: Ban,
    badgeClassName: "border-warn/60 bg-warn/10 text-foreground",
    iconClassName: "text-warn",
  },
};

const DEFAULT_ATTACK_TOGGLES = {
  mode: "all" as const,
  selected: [] as string[],
  include_adaptive: false,
  adaptive_budgets: [] as number[],
  include_post_freeze: false,
};

function clampPercent(progress: number): number {
  if (!Number.isFinite(progress)) {
    return 0;
  }
  return Math.min(100, Math.max(0, progress * 100));
}

export function RunProgressCard({ run, watching, onToggleWatching }: RunProgressCardProps) {
  const style = STATUS_STYLE[run.status] ?? STATUS_STYLE.queued;
  const StatusIcon = style.icon;
  const isActive = run.status === "queued" || run.status === "running";
  const percent = clampPercent(run.progress);
  const toggles = run.config.attack_toggles ?? DEFAULT_ATTACK_TOGGLES;
  const selected = toggles.selected ?? [];
  const adaptiveBudgets = toggles.adaptive_budgets ?? [];

  return (
    <Card className="gap-0 py-0" data-run-status={run.status}>
      <CardHeader className="border-b border-border/70 px-4 py-3">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="min-w-0 space-y-1">
            <CardTitle className="text-sm">Attack run</CardTitle>
            <CardDescription className="font-mono text-[11px] break-all">
              {run.run_id}
            </CardDescription>
          </div>
          <Badge variant="outline" className={cn("gap-1.5", style.badgeClassName)}>
            <StatusIcon className={cn("size-3", style.iconClassName)} aria-hidden="true" />
            {style.label}
          </Badge>
        </div>
      </CardHeader>

      <CardContent className="space-y-3 px-4 py-4">
        <div className="space-y-1.5">
          <div className="flex items-center justify-between gap-2 text-xs">
            <span className="font-medium text-foreground">Harness progress</span>
            <span className="font-mono text-muted-foreground">{percent.toFixed(0)}%</span>
          </div>
          <Progress
            value={percent}
            aria-label={`Run progress ${percent.toFixed(0)}%`}
            data-testid="run-progress"
          />
          <p className="text-[11px] leading-snug text-muted-foreground">
            {isActive
              ? watching
                ? "Polling GET /runs/{id} every 1 s until the run reaches a terminal state."
                : "Progress polling is paused. The harness keeps running on the API server."
              : run.status === "completed"
                ? "Run completed. Decisions and summary are now read from the results API."
                : "Run reached a terminal state; no further polling will occur."}
          </p>
        </div>

        <dl className="grid grid-cols-2 gap-x-3 gap-y-2 text-xs sm:grid-cols-3">
          <div className="min-w-0">
            <dt className="text-[10px] tracking-wide text-muted-foreground uppercase">System</dt>
            <dd className="truncate font-mono text-foreground">
              {run.config.systems.join(", ") || "—"}
            </dd>
          </div>
          <div className="min-w-0">
            <dt className="text-[10px] tracking-wide text-muted-foreground uppercase">Suite</dt>
            <dd className="truncate font-mono text-foreground">
              {run.config.suites.join(", ") || "—"}
            </dd>
          </div>
          <div className="min-w-0">
            <dt className="text-[10px] tracking-wide text-muted-foreground uppercase">Seed</dt>
            <dd className="font-mono text-foreground">{run.config.seed}</dd>
          </div>
          <div className="min-w-0">
            <dt className="text-[10px] tracking-wide text-muted-foreground uppercase">
              Attack mode
            </dt>
            <dd className="font-mono text-foreground">{toggles.mode}</dd>
          </div>
          <div className="min-w-0">
            <dt className="text-[10px] tracking-wide text-muted-foreground uppercase">
              Adaptive
            </dt>
            <dd className="font-mono text-foreground">
              {toggles.include_adaptive ? "included" : "off"}
              {adaptiveBudgets.length > 0 ? ` · budget ${adaptiveBudgets.join(", ")}` : ""}
            </dd>
          </div>
          <div className="min-w-0">
            <dt className="text-[10px] tracking-wide text-muted-foreground uppercase">
              Post-freeze
            </dt>
            <dd className="font-mono text-foreground">
              {toggles.include_post_freeze ? "included" : "excluded"}
            </dd>
          </div>
        </dl>

        {toggles.mode === "selected" && selected.length > 0 ? (
          <div className="space-y-1">
            <p className="text-[10px] tracking-wide text-muted-foreground uppercase">Selected</p>
            <div className="flex flex-wrap gap-1">
              {selected.map((item) => (
                <Badge key={item} variant="outline" className="font-mono text-[10px]">
                  {item}
                </Badge>
              ))}
            </div>
          </div>
        ) : null}

        {run.error ? (
          <Alert variant="destructive" className="py-2">
            <ShieldAlert className="size-4" aria-hidden="true" />
            <AlertTitle className="text-xs">Harness error</AlertTitle>
            <AlertDescription className="text-xs break-words">{run.error}</AlertDescription>
          </Alert>
        ) : null}

        {run.status === "cancelled" && !run.error ? (
          <Alert className="border-warn/50 bg-warn/5 py-2">
            <Ban className="size-4 text-warn" aria-hidden="true" />
            <AlertTitle className="text-xs">Run cancelled</AlertTitle>
            <AlertDescription className="text-xs">
              Cancelled runs do not publish a results summary or decision records.
            </AlertDescription>
          </Alert>
        ) : null}

        {isActive ? (
          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={onToggleWatching}
              aria-pressed={watching}
            >
              {watching ? (
                <Pause className="size-3.5" aria-hidden="true" />
              ) : (
                <Play className="size-3.5" aria-hidden="true" />
              )}
              {watching ? "Pause polling" : "Resume polling"}
            </Button>
            {!watching ? (
              <span className="text-[11px] text-muted-foreground">Polling paused</span>
            ) : null}
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}
