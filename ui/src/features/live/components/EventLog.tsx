import { ArrowDownUp, ListFilter } from "lucide-react";
import { useMemo, useRef, useState } from "react";

import { Badge } from "@/components/ui/badge";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { cn } from "@/lib/utils";

import {
  decisionOutcomeSummary,
  describeEvent,
  eventLens,
  eventTypeLabel,
  formatSimTime,
  matchesOutcomeFilter,
  type OutcomeFilter,
} from "../event-model";
import type { SimEvent } from "../types";

const ROW_HEIGHT = 46;
const VIEWPORT_HEIGHT = 320;
const OVERSCAN = 6;

const EVENT_TYPE_FILTERS = [
  { value: "all", label: "All types" },
  { value: "token", label: "Token issued / delegated" },
  { value: "invoke", label: "Invoke" },
  { value: "decision", label: "Decision" },
  { value: "revoked", label: "Revoked" },
  { value: "attack_attempt", label: "Attack attempt" },
  { value: "alert", label: "Alert" },
  { value: "lifecycle", label: "Run lifecycle" },
] as const;

type EventTypeFilter = (typeof EVENT_TYPE_FILTERS)[number]["value"];

const OUTCOME_FILTERS: Array<{ value: OutcomeFilter; label: string }> = [
  { value: "all", label: "All outcomes" },
  { value: "allow", label: "Allow" },
  { value: "deny", label: "Deny" },
  { value: "attack_succeeded", label: "Attack succeeded / alert" },
  { value: "false_denial", label: "False denial" },
];

function matchesTypeFilter(event: SimEvent, filter: EventTypeFilter): boolean {
  switch (filter) {
    case "all":
      return true;
    case "token":
      return event.type === "token_issued" || event.type === "delegated";
    case "lifecycle":
      return event.type === "run_started" || event.type === "run_finished";
    default:
      return event.type === filter;
  }
}

export interface EventLogProps {
  events: readonly SimEvent[];
  revealedCount: number;
  totalLensCount: number;
}

export function EventLog({ events, revealedCount, totalLensCount }: EventLogProps) {
  const [typeFilter, setTypeFilter] = useState<EventTypeFilter>("all");
  const [outcomeFilter, setOutcomeFilter] = useState<OutcomeFilter>("all");
  const [systemFilter, setSystemFilter] = useState<string>("all");
  const [descending, setDescending] = useState(false);
  const [scrollTop, setScrollTop] = useState(0);
  const viewportRef = useRef<HTMLDivElement>(null);

  const systems = useMemo(() => {
    const found = new Set<string>();
    for (const event of events) {
      const system = eventLens(event).system;
      if (system) {
        found.add(system);
      }
    }
    return [...found].sort();
  }, [events]);

  const filtered = useMemo(() => {
    const rows = events.filter((event) => {
      if (!matchesTypeFilter(event, typeFilter)) {
        return false;
      }
      if (!matchesOutcomeFilter(event, outcomeFilter)) {
        return false;
      }
      if (systemFilter !== "all" && eventLens(event).system !== systemFilter) {
        return false;
      }
      return true;
    });
    return descending ? [...rows].reverse() : rows;
  }, [events, typeFilter, outcomeFilter, systemFilter, descending]);

  const total = filtered.length;
  const start = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - OVERSCAN);
  const end = Math.min(total, Math.ceil((scrollTop + VIEWPORT_HEIGHT) / ROW_HEIGHT) + OVERSCAN);
  const visible = filtered.slice(start, end);
  const lastDecision = useMemo(() => {
    for (let index = events.length - 1; index >= 0; index -= 1) {
      const decision = events[index]?.decision;
      if (decision) {
        return decision;
      }
    }
    return null;
  }, [events]);

  const liveSummary = lastDecision
    ? `Latest decision: ${lastDecision.decision.toUpperCase()} ${lastDecision.reasonCode}, outcome ${lastDecision.outcome}.`
    : "No decisions revealed yet.";

  return (
    <section
      aria-label="Simulation event log"
      data-testid="event-log"
      className="rounded-lg border border-border/80 bg-card"
    >
      <div className="flex flex-wrap items-center gap-2 border-b border-border/70 px-3 py-2">
        <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
          <ListFilter className="size-3.5 text-vdap" aria-hidden="true" />
          <span className="font-medium text-foreground">Event log</span>
          <Badge
            variant="outline"
            className="font-mono text-[10px] font-normal tabular-nums text-muted-foreground"
          >
            {revealedCount}/{totalLensCount} revealed
          </Badge>
        </div>
        <div className="ml-auto flex flex-wrap items-center gap-2">
          <Select
            value={systemFilter}
            onValueChange={(value) => {
              setSystemFilter(value);
              setScrollTop(0);
            }}
          >
            <SelectTrigger
              size="sm"
              aria-label="Filter events by system"
              data-testid="event-log-system-filter"
              className="h-7 w-32 font-mono text-[11px]"
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All systems</SelectItem>
              {systems.map((system) => (
                <SelectItem key={system} value={system}>
                  {system}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Select
            value={typeFilter}
            onValueChange={(value) => {
              setTypeFilter(value as EventTypeFilter);
              setScrollTop(0);
            }}
          >
            <SelectTrigger
              size="sm"
              aria-label="Filter events by type"
              data-testid="event-log-type-filter"
              className="h-7 w-40 text-[11px]"
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {EVENT_TYPE_FILTERS.map((option) => (
                <SelectItem key={option.value} value={option.value}>
                  {option.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Select
            value={outcomeFilter}
            onValueChange={(value) => {
              setOutcomeFilter(value as OutcomeFilter);
              setScrollTop(0);
            }}
          >
            <SelectTrigger
              size="sm"
              aria-label="Filter events by outcome"
              data-testid="event-log-outcome-filter"
              className="h-7 w-40 text-[11px]"
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {OUTCOME_FILTERS.map((option) => (
                <SelectItem key={option.value} value={option.value}>
                  {option.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <button
            type="button"
            onClick={() => {
              setDescending((value) => !value);
              setScrollTop(0);
            }}
            aria-pressed={descending}
            className="inline-flex h-7 items-center gap-1 rounded-md border border-border px-2 font-mono text-[10px] text-muted-foreground transition-colors hover:text-foreground"
            title={descending ? "Showing newest first" : "Showing oldest first"}
          >
            <ArrowDownUp className="size-3" aria-hidden="true" />
            {descending ? "Newest first" : "Oldest first"}
          </button>
        </div>
      </div>

      <p aria-live="polite" data-testid="event-log-live-summary" className="sr-only">
        {liveSummary}
      </p>

      {total === 0 ? (
        <div className="flex min-h-[140px] items-center justify-center px-4 text-xs text-muted-foreground">
          {revealedCount === 0
            ? "Play or step through the run to reveal recorded events."
            : "No events match the current filters."}
        </div>
      ) : (
        <div
          ref={viewportRef}
          role="log"
          aria-label="Filtered event stream"
          tabIndex={0}
          onScroll={(event) => setScrollTop(event.currentTarget.scrollTop)}
          className="max-h-[320px] overflow-auto"
          style={{ height: Math.min(VIEWPORT_HEIGHT, total * ROW_HEIGHT) }}
        >
          <div style={{ height: total * ROW_HEIGHT, position: "relative" }}>
            {visible.map((event, offset) => {
              const index = start + offset;
              const decision = event.decision;
              const isDeny = decision?.decision === "deny";
              const isFn = decision?.outcome === "FN";
              return (
                <div
                  key={`${event.seq}-${index}`}
                  data-testid="event-log-row"
                  data-seq={event.seq}
                  data-type={event.type}
                  style={{
                    position: "absolute",
                    top: index * ROW_HEIGHT,
                    left: 0,
                    right: 0,
                    height: ROW_HEIGHT,
                  }}
                  className="flex items-center gap-3 border-b border-border/40 px-3 font-mono text-[11px]"
                >
                  <span className="w-12 shrink-0 tabular-nums text-muted-foreground">
                    #{event.seq}
                  </span>
                  <span className="w-14 shrink-0 tabular-nums text-muted-foreground">
                    {formatSimTime(event.tSim)}
                  </span>
                  <span className="w-28 shrink-0 truncate text-[10px] uppercase tracking-wider text-muted-foreground">
                    {eventTypeLabel(event.type)}
                  </span>
                  <span className="min-w-0 flex-1 truncate text-foreground" title={describeEvent(event)}>
                    {describeEvent(event)}
                  </span>
                  {decision ? (
                    <span
                      className={cn(
                        "shrink-0 rounded-sm border px-1.5 py-0.5 text-[9px] uppercase tracking-wider",
                        isFn
                          ? "border-attacker/60 text-attacker"
                          : isDeny
                            ? "border-allow/60 text-allow"
                            : decision.outcome === "FP"
                              ? "border-deny/60 text-deny"
                              : "border-border text-muted-foreground",
                      )}
                      title={decisionOutcomeSummary(event)}
                    >
                      {decision.decision === "allow" ? "allow" : "deny"} · {decision.outcome}
                    </span>
                  ) : null}
                </div>
              );
            })}
          </div>
        </div>
      )}
    </section>
  );
}
