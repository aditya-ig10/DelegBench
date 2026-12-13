import { GitCommitHorizontal, ShieldAlert } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Separator } from "@/components/ui/separator";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { cn } from "@/lib/utils";

import { formatBytes, formatLatency } from "../event-model";
import {
  describeChainLinks,
  describeScopeSummary,
  stateLabel,
  type LiveEdge,
  type LiveGraph,
  type LiveNode,
} from "../graph-model";
import { NODE_STATE_ICON, NODE_STATE_TEXT } from "../state-presentation";
import type { DecisionInfo, EntityState } from "../types";

export interface EntityDetailsSheetProps {
  graph: LiveGraph;
  secondaryGraph?: LiveGraph | null;
  selectedNodeId: string | null;
  selectedEdgeId: string | null;
  onClose: () => void;
}

function OutcomePill({ decision }: { decision: DecisionInfo }) {
  const tone =
    decision.outcome === "FN"
      ? "border-attacker/60 text-attacker"
      : decision.outcome === "FP"
        ? "border-deny/60 text-deny"
        : decision.decision === "deny"
          ? "border-allow/60 text-allow"
          : "border-border text-muted-foreground";
  return (
    <span
      className={cn(
        "inline-flex shrink-0 items-center rounded-sm border px-1.5 py-0.5 font-mono text-[9px] uppercase tracking-wider",
        tone,
      )}
    >
      {decision.decision} · {decision.outcome}
    </span>
  );
}

function DecisionList({ decisions, graph }: { decisions: DecisionInfo[]; graph: LiveGraph }) {
  if (decisions.length === 0) {
    return (
      <p className="text-xs text-muted-foreground">
        No gateway decision has touched this entity in the revealed prefix.
      </p>
    );
  }
  return (
    <ul className="space-y-2">
      {decisions.map((decision, index) => {
        const chainLinks = describeChainLinks(graph, decision.chainLinkIds);
        return (
          <li
            key={`${decision.requestId ?? "request"}-${index}`}
            className="rounded-md border border-border/70 bg-muted/20 px-2.5 py-2"
          >
            <div className="flex flex-wrap items-center gap-2">
              <OutcomePill decision={decision} />
              <span className="font-mono text-[11px] text-foreground">{decision.reasonCode}</span>
              {decision.attackId ? (
                <Badge
                  variant="outline"
                  className="h-4 border-attacker/50 px-1 font-mono text-[9px] text-attacker"
                >
                  {decision.attackId}
                </Badge>
              ) : null}
            </div>
            <dl className="mt-1.5 grid grid-cols-2 gap-x-3 gap-y-1 font-mono text-[10px] text-muted-foreground">
              <div className="col-span-2 flex items-center justify-between gap-2">
                <dt>request</dt>
                <dd className="truncate text-foreground/90">{decision.requestId ?? "—"}</dd>
              </div>
              <div className="flex items-center justify-between gap-2">
                <dt>latency</dt>
                <dd className="tabular-nums text-foreground/90">
                  {formatLatency(decision.latencyNs)}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-2">
                <dt>depth</dt>
                <dd className="tabular-nums text-foreground/90">{decision.chainDepth ?? "—"}</dd>
              </div>
              <div className="flex items-center justify-between gap-2">
                <dt>bytes</dt>
                <dd className="tabular-nums text-foreground/90">
                  {formatBytes(decision.tokenBytes)}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-2">
                <dt>strategy</dt>
                <dd className="truncate text-foreground/90">{decision.strategy ?? "—"}</dd>
              </div>
            </dl>
            {chainLinks.length > 0 ? (
              <div className="mt-2">
                <p className="font-mono text-[9px] uppercase tracking-[0.12em] text-muted-foreground">
                  Chain links
                </p>
                <ol className="mt-1 flex flex-wrap items-center gap-1">
                  {chainLinks.map((linkId, linkIndex) => (
                    <li key={`${linkId}-${linkIndex}`} className="flex items-center gap-1">
                      {linkIndex > 0 ? (
                        <span className="font-mono text-[10px] text-muted-foreground">→</span>
                      ) : null}
                      <span className="max-w-[140px] truncate rounded-sm border border-border/70 bg-background px-1.5 py-0.5 font-mono text-[10px] text-foreground">
                        {linkId}
                      </span>
                    </li>
                  ))}
                </ol>
              </div>
            ) : null}
          </li>
        );
      })}
    </ul>
  );
}

function StateBadge({ state }: { state: EntityState }) {
  const Icon = NODE_STATE_ICON[state];
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 font-mono text-[10px] font-medium uppercase tracking-wider",
        NODE_STATE_TEXT[state],
      )}
    >
      <Icon className="size-3" aria-hidden="true" />
      {stateLabel(state)}
    </span>
  );
}

function NodeDetails({ node, graph }: { node: LiveNode; graph: LiveGraph }) {
  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-2">
        <StateBadge state={node.state} />
        {node.reasonCode ? (
          <span
            className="max-w-[60%] truncate font-mono text-[11px] text-muted-foreground"
            title={node.reasonCode}
          >
            {node.reasonCode}
          </span>
        ) : null}
      </div>
      <dl className="grid grid-cols-2 gap-2 rounded-md border border-border/70 bg-muted/20 p-2.5 font-mono text-[11px]">
        <Meta label="Agent id" value={node.nodeId ?? "—"} className="col-span-2" />
        <Meta label="Parent" value={node.parentNodeId ?? "root"} className="col-span-2" />
        <Meta label="Depth" value={node.depth !== null ? String(node.depth) : "—"} />
        <Meta label="Token bytes" value={formatBytes(node.tokenBytes)} />
        <Meta label="System" value={node.system ?? "—"} />
        <Meta label="Suite" value={node.suite ?? "—"} />
        <Meta label="Seed" value={node.seed !== null ? String(node.seed) : "—"} />
        <Meta
          label="State seq"
          value={node.stateSeq >= 0 ? String(node.stateSeq) : "—"}
        />
        <Meta
          label="Decisions"
          value={`${node.allowCount} allow · ${node.denyCount} deny`}
          className="col-span-2"
        />
        {node.attackClass ? (
          <Meta
            label="Attack"
            value={`${node.attackClass}${node.defenseCap ? ` · needs ${node.defenseCap}` : ""}`}
            className="col-span-2"
          />
        ) : null}
      </dl>

      {node.scope ? (
        <div>
          <h4 className="mb-1 font-mono text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
            Scope
          </h4>
          <pre className="whitespace-pre-wrap rounded-md border border-border/70 bg-background/60 p-2.5 font-mono text-[10px] leading-relaxed text-foreground/90">
            {describeScopeSummary(node.scope)}
          </pre>
        </div>
      ) : null}

      {node.revokedAtSeq !== null ? (
        <div className="flex items-center gap-2 rounded-md border border-revoked/60 bg-revoked/5 px-2.5 py-2 text-xs text-foreground">
          <ShieldAlert className="size-3.5 text-revoked" aria-hidden="true" />
          Revoked at seq {node.revokedAtSeq}
        </div>
      ) : null}

      <Separator />

      <div>
        <h4 className="mb-2 flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
          <GitCommitHorizontal className="size-3" aria-hidden="true" />
          Last decisions ({node.decisions.length})
        </h4>
        <DecisionList decisions={node.decisions} graph={graph} />
      </div>
    </div>
  );
}

function EdgeDetails({ edge, graph }: { edge: LiveEdge; graph: LiveGraph }) {
  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-2">
        <StateBadge state={edge.state} />
        {edge.reasonCode ? (
          <span
            className="max-w-[60%] truncate font-mono text-[11px] text-muted-foreground"
            title={edge.reasonCode}
          >
            {edge.reasonCode}
          </span>
        ) : null}
      </div>
      <p className="rounded-md border border-border/70 bg-muted/20 px-2.5 py-2 text-xs text-foreground">
        {edge.label}
      </p>
      <dl className="grid grid-cols-2 gap-2 rounded-md border border-border/70 bg-muted/20 p-2.5 font-mono text-[11px]">
        <Meta label="Kind" value={edge.kind} />
        <Meta label="Bytes" value={formatBytes(edge.tokenBytes)} />
        <Meta label="Source" value={edge.source} className="col-span-2" />
        <Meta label="Target" value={edge.target} className="col-span-2" />
        <Meta
          label="Decisions"
          value={`${edge.allowCount} allow · ${edge.denyCount} deny`}
          className="col-span-2"
        />
        <Meta
          label="Last seq"
          value={edge.lastSeq !== null ? String(edge.lastSeq) : "—"}
        />
        <Meta
          label="State seq"
          value={edge.stateSeq >= 0 ? String(edge.stateSeq) : "—"}
        />
      </dl>
      {edge.attackId ? (
        <div className="rounded-md border border-attacker/40 bg-attacker/5 px-2.5 py-2 text-xs text-foreground">
          Attack edge for <span className="font-mono">{edge.attackId}</span>
        </div>
      ) : null}
      {edge.lastDecision ? (
        <div className="rounded-md border border-border/70 bg-background/60 px-2.5 py-2 font-mono text-[10px] text-muted-foreground">
          Latest decision requested{" "}
          <span className="text-foreground">
            {edge.lastDecision.requestId ?? "—"}
          </span>{" "}
          · latency {formatLatency(edge.lastDecision.latencyNs)}
        </div>
      ) : null}
      {edge.scope ? (
        <div>
          <h4 className="mb-1 font-mono text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
            Scope
          </h4>
          <pre className="whitespace-pre-wrap rounded-md border border-border/70 bg-background/60 p-2.5 font-mono text-[10px] leading-relaxed text-foreground/90">
            {describeScopeSummary(edge.scope)}
          </pre>
        </div>
      ) : null}
      <Separator />
      <div>
        <h4 className="mb-2 flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
          <GitCommitHorizontal className="size-3" aria-hidden="true" />
          Last decisions ({edge.decisions.length})
        </h4>
        <DecisionList decisions={edge.decisions} graph={graph} />
      </div>
    </div>
  );
}

function Meta({
  label,
  value,
  className,
}: {
  label: string;
  value: string;
  className?: string;
}) {
  return (
    <div className={cn("min-w-0", className)}>
      <dt className="text-[9px] uppercase tracking-[0.12em] text-muted-foreground">{label}</dt>
      <dd className="truncate text-foreground/90" title={value}>
        {value}
      </dd>
    </div>
  );
}

export function EntityDetailsSheet({
  graph,
  secondaryGraph = null,
  selectedNodeId,
  selectedEdgeId,
  onClose,
}: EntityDetailsSheetProps) {
  const node = selectedNodeId
    ? (graph.nodes.find((candidate) => candidate.id === selectedNodeId) ??
      secondaryGraph?.nodes.find((candidate) => candidate.id === selectedNodeId))
    : undefined;
  const edge = selectedEdgeId
    ? (graph.edges.find((candidate) => candidate.id === selectedEdgeId) ??
      secondaryGraph?.edges.find((candidate) => candidate.id === selectedEdgeId))
    : undefined;
  const detailGraph = node
    ? graph.nodes.some((candidate) => candidate.id === node.id) || !secondaryGraph
      ? graph
      : secondaryGraph
    : edge
      ? graph.edges.some((candidate) => candidate.id === edge.id) || !secondaryGraph
        ? graph
        : secondaryGraph
      : graph;
  const open = Boolean(node || edge);
  const title = node ? node.label : edge ? edge.label : "Selection";
  const description = node
    ? "Token link details, scope and gateway decisions for this graph node."
    : "Delegation or invocation edge details and gateway decisions.";

  return (
    <Sheet
      open={open}
      onOpenChange={(next) => {
        if (!next) {
          onClose();
        }
      }}
    >
      <SheetContent side="right" className="w-full sm:max-w-md">
        <SheetHeader>
          <SheetTitle className="truncate font-mono text-sm">{title}</SheetTitle>
          <SheetDescription>{description}</SheetDescription>
        </SheetHeader>
        <div className="min-h-0 flex-1 overflow-y-auto px-4 pb-4">
          {node ? <NodeDetails node={node} graph={detailGraph} /> : null}
          {edge ? <EdgeDetails edge={edge} graph={detailGraph} /> : null}
        </div>
      </SheetContent>
    </Sheet>
  );
}
