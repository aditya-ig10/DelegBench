import { ArrowDown, ArrowUp, ChevronsUpDown } from "lucide-react";
import { useMemo, useState } from "react";

import type { ResultsSummary } from "@/api/client";
import { DataProvenanceFooter, provenanceFromContract } from "@/components/provenance";
import { Badge } from "@/components/ui/badge";
import { Card } from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  CiWhisker,
  NaCell,
  ReimplementationBadge,
  SystemSwatch,
} from "@/features/results/ResultsBits";
import {
  DEFAULT_RESULTS_VIEW_META,
  buildLeaderboard,
  buildSystemColors,
  colorForSystem,
  formatCi,
  formatCount,
  formatRateEstimate,
  isNaRate,
  rateNumber,
  sortLeaderboardRows,
  type LeaderboardRow,
  type LeaderboardSortKey,
  type ResultsViewMeta,
  type SortDirection,
} from "@/features/results/model";

function SortHeader({
  label,
  sortKey,
  activeKey,
  direction,
  onSort,
  align = "left",
}: {
  label: string;
  sortKey: LeaderboardSortKey;
  activeKey: LeaderboardSortKey;
  direction: SortDirection;
  onSort: (key: LeaderboardSortKey) => void;
  align?: "left" | "right";
}) {
  const active = activeKey === sortKey;
  const Icon = !active ? ChevronsUpDown : direction === "asc" ? ArrowUp : ArrowDown;
  return (
    <TableHead
      aria-sort={active ? (direction === "asc" ? "ascending" : "descending") : "none"}
      className={`h-9 text-[10px] uppercase tracking-wider ${align === "right" ? "text-right" : ""}`}
    >
      <button
        type="button"
        onClick={() => onSort(sortKey)}
        className="inline-flex items-center gap-1 rounded-sm font-medium uppercase tracking-wider text-muted-foreground transition-colors hover:text-foreground focus-visible:text-foreground"
        title={`Sort by ${label}`}
      >
        {label}
        <Icon className="size-3" aria-hidden="true" />
      </button>
    </TableHead>
  );
}

function RateCell({
  estimate,
  kind,
  naTitle,
}: {
  estimate: LeaderboardRow["detectionAll"] | null;
  kind: "detection" | "false_denial";
  naTitle?: string;
}) {
  if (!estimate || isNaRate(estimate)) {
    return <NaCell title={naTitle ?? "N/A — not counted as a pass"} />;
  }
  const ci = formatCi(estimate);
  const rate = rateNumber(estimate);
  return (
    <div className="flex flex-col gap-1">
      <div className="flex items-center gap-2">
        <span className="font-mono text-xs tabular-nums text-foreground">
          {formatRateEstimate(estimate)}
        </span>
        <CiWhisker rate={rate} low={estimate.ci_low ?? null} high={estimate.ci_high ?? null} />
      </div>
      <span className="font-mono text-[10px] tabular-nums text-muted-foreground">
        {kind === "detection" ? "TP" : "FP"} {formatCount(estimate.successes)}/
        {formatCount(estimate.trials)}
        {ci ? ` · 95% CI ${ci}` : ""}
      </span>
    </div>
  );
}

export function OverviewTab({
  summary,
  meta = DEFAULT_RESULTS_VIEW_META,
}: {
  summary: ResultsSummary;
  meta?: ResultsViewMeta;
}) {
  const [sortKey, setSortKey] = useState<LeaderboardSortKey>("detectionAll");
  const [direction, setDirection] = useState<SortDirection>("desc");
  const colors = useMemo(() => buildSystemColors(summary), [summary]);
  const rows = useMemo(
    () =>
      sortLeaderboardRows(
        buildLeaderboard(summary, { auditAvailable: !meta.seedFiltered }),
        sortKey,
        direction,
      ),
    [summary, sortKey, direction, meta.seedFiltered],
  );

  const handleSort = (key: LeaderboardSortKey) => {
    if (key === sortKey) {
      setDirection((current) => (current === "asc" ? "desc" : "asc"));
    } else {
      setSortKey(key);
      setDirection(key === "falseDenial" || key === "system" ? "asc" : "desc");
    }
  };

  return (
    <Card className="gap-0 overflow-hidden border-border/80 py-0">
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-border/70 px-4 py-3">
        <div className="min-w-0 space-y-0.5">
          <h2 className="text-sm font-medium tracking-tight text-foreground">Leaderboard</h2>
          <p className="max-w-prose text-xs leading-relaxed text-muted-foreground">
            Sortable comparison of every system in this bundle. Detection is shown in both views;
            in-scope excludes attack classes whose required defense capability the system does not
            claim. N/A cells are hatched and never counted as passes.
          </p>
        </div>
        <Badge
          variant="outline"
          className="h-5 border-border px-1.5 font-mono text-[10px] tabular-nums text-muted-foreground"
        >
          {rows.length} systems
        </Badge>
      </div>
      <div className="overflow-x-auto">
        <Table data-testid="leaderboard-table">
          <TableHeader className="bg-muted/30">
            <TableRow className="hover:bg-transparent">
              <SortHeader
                label="System"
                sortKey="system"
                activeKey={sortKey}
                direction={direction}
                onSort={handleSort}
              />
              <SortHeader
                label="Detection · all attacks"
                sortKey="detectionAll"
                activeKey={sortKey}
                direction={direction}
                onSort={handleSort}
              />
              <SortHeader
                label="Detection · in-scope"
                sortKey="detectionInScope"
                activeKey={sortKey}
                direction={direction}
                onSort={handleSort}
              />
              <SortHeader
                label="False denial ↓"
                sortKey="falseDenial"
                activeKey={sortKey}
                direction={direction}
                onSort={handleSort}
              />
              <SortHeader
                label="Audit ratio"
                sortKey="auditRatio"
                activeKey={sortKey}
                direction={direction}
                onSort={handleSort}
              />
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.map((row) => (
              <TableRow key={row.system} data-testid={`leaderboard-row-${row.system}`}>
                <TableCell className="py-2.5 align-top">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <SystemSwatch color={colorForSystem(colors, row.system)} />
                    <span className="font-mono text-xs font-medium text-foreground">
                      {row.system}
                    </span>
                    {row.reimplementation ? <ReimplementationBadge /> : null}
                  </div>
                  <p className="mt-0.5 pl-3.5 font-mono text-[10px] text-muted-foreground">
                    v{row.version}
                  </p>
                </TableCell>
                <TableCell className="py-2.5 align-top">
                  <RateCell estimate={row.detectionAll} kind="detection" />
                </TableCell>
                <TableCell className="py-2.5 align-top">
                  <RateCell
                    estimate={row.detectionInScope}
                    kind="detection"
                    naTitle="In-scope detection is N/A in this bundle — not treated as a pass"
                  />
                </TableCell>
                <TableCell className="py-2.5 align-top">
                  <RateCell
                    estimate={row.falseDenial}
                    kind="false_denial"
                    naTitle="False denial is N/A — not treated as zero"
                  />
                </TableCell>
                <TableCell className="py-2.5 align-top">
                  {row.auditAvailable && row.auditRatio != null ? (
                    <div className="flex flex-col gap-0.5">
                      <span className="font-mono text-xs tabular-nums text-foreground">
                        {(row.auditRatio * 100).toFixed(1)}%
                      </span>
                      <span className="font-mono text-[10px] text-muted-foreground">
                        {row.auditComplete ? "complete" : "incomplete"}
                      </span>
                    </div>
                  ) : (
                    <div className="flex flex-col items-start gap-1">
                      <NaCell
                        title={
                          row.auditAvailable
                            ? "Audit completeness is N/A in this bundle"
                            : "Audit completeness is measured from the event log and is not recomputed for a seed subset"
                        }
                      />
                      {row.auditAvailable ? null : (
                        <span className="font-mono text-[10px] text-muted-foreground">
                          not recomputed
                        </span>
                      )}
                    </div>
                  )}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
      <div className="border-t border-border/70 px-4 pt-3 pb-4">
        <DataProvenanceFooter
          {...provenanceFromContract(summary.provenance, { source: meta.source })}
        />
      </div>
    </Card>
  );
}
