import { motion } from "framer-motion";
import {
  ArrowDown,
  ArrowRight,
  GitBranch,
  KeyRound,
  ListTree,
  Network,
  ShieldCheck,
  Sparkles,
  type LucideIcon,
} from "lucide-react";
import { useMemo, useState } from "react";

import { EASE_PREMIUM } from "@/components/motion";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import { formatBytes, formatLatency } from "../event-model";
import {
  AUTHORITY_NODE_ID,
  GATEWAY_NODE_ID,
  sortedGraphEdges,
  sortedGraphNodes,
  stateLabel,
  type LiveEdge,
  type LiveGraph,
  type LiveNode,
} from "../graph-model";
import { NODE_STATE_CLASS, NODE_STATE_ICON, NODE_STATE_TEXT } from "../state-presentation";
import type { EntityState } from "../types";

const NODE_KIND_ICON: Record<LiveNode["kind"], LucideIcon> = {
  authority: KeyRound,
  link: GitBranch,
  gateway: ShieldCheck,
  attacker: Sparkles,
};

const NODE_KIND_LABEL: Record<LiveNode["kind"], string> = {
  authority: "Root authority",
  link: "Delegation link",
  gateway: "Gateway",
  attacker: "Attacker",
};

type StateFilter = "all" | "denied" | "allowed" | "revoked";

interface StageGroup {
  key: string;
  label: string;
  hint: string;
  nodes: LiveNode[];
}

function groupIntoStages(nodes: LiveNode[]): StageGroup[] {
  const authorities: LiveNode[] = [];
  const gateways: LiveNode[] = [];
  const attackers: LiveNode[] = [];
  const byDepth = new Map<number, LiveNode[]>();
  const otherLinks: LiveNode[] = [];

  for (const node of nodes) {
    if (node.id === AUTHORITY_NODE_ID || node.kind === "authority") {
      authorities.push(node);
    } else if (node.id === GATEWAY_NODE_ID || node.kind === "gateway") {
      gateways.push(node);
    } else if (node.kind === "attacker") {
      attackers.push(node);
    } else if (typeof node.depth === "number" && Number.isFinite(node.depth)) {
      const bucket = byDepth.get(node.depth);
      if (bucket) {
        bucket.push(node);
      } else {
        byDepth.set(node.depth, [node]);
      }
    } else {
      otherLinks.push(node);
    }
  }

  const stages: StageGroup[] = [];
  if (authorities.length > 0) {
    stages.push({
      key: "stage-authority",
      label: "Origin",
      hint: "Root issuer",
      nodes: authorities,
    });
  }

  const sortedDepths = Array.from(byDepth.keys()).sort((a, b) => a - b);
  for (const depth of sortedDepths) {
    stages.push({
      key: `stage-depth-${depth}`,
      label: `Depth ${depth}`,
      hint: depth === 0 ? "Root tokens" : `Delegated hop ${depth}`,
      nodes: byDepth.get(depth) ?? [],
    });
  }

  if (otherLinks.length > 0) {
    stages.push({
      key: "stage-links-other",
      label: "Links",
      hint: "Additional delegation links",
      nodes: otherLinks,
    });
  }

  if (gateways.length > 0) {
    stages.push({
      key: "stage-gateway",
      label: "Enforcement",
      hint: "Gateway decision point",
      nodes: gateways,
    });
  }

  if (attackers.length > 0) {
    stages.push({
      key: "stage-attacker",
      label: "Adversary",
      hint: "Attacker traffic",
      nodes: attackers,
    });
  }

  return stages;
}

/**
 * Returns the set of node ids connected directly or transitively to `focusId`
 * (ancestors and descendants), so hovering/selecting cleanly highlights a path.
 */
function buildLineageSet(focusId: string | null, edges: LiveEdge[]): Set<string> | null {
  if (!focusId) {
    return null;
  }
  const parents = new Map<string, string[]>();
  const children = new Map<string, string[]>();

  for (const edge of edges) {
    const pList = parents.get(edge.target);
    if (pList) pList.push(edge.source);
    else parents.set(edge.target, [edge.source]);

    const cList = children.get(edge.source);
    if (cList) cList.push(edge.target);
    else children.set(edge.source, [edge.target]);
  }

  const visited = new Set<string>([focusId]);
  const walk = (start: string, adjacency: Map<string, string[]>) => {
    const stack = [start];
    while (stack.length > 0) {
      const current = stack.pop()!;
      for (const next of adjacency.get(current) ?? []) {
        if (!visited.has(next)) {
          visited.add(next);
          stack.push(next);
        }
      }
    }
  };

  walk(focusId, parents);
  walk(focusId, children);
  return visited;
}

interface StageCardProps {
  node: LiveNode;
  incomingEdges: LiveEdge[];
  selected: boolean;
  dimmed: boolean;
  highlighted: boolean;
  onSelect: () => void;
  onSelectEdge: (edgeId: string) => void;
  onHoverChange: (hovered: boolean) => void;
}

function StageCard({
  node,
  incomingEdges,
  selected,
  dimmed,
  highlighted,
  onSelect,
  onSelectEdge,
  onHoverChange,
}: StageCardProps) {
  const KindIcon = NODE_KIND_ICON[node.kind];
  const StateIcon = NODE_STATE_ICON[node.state];
  const primaryEdge = incomingEdges[0] ?? null;

  return (
    <motion.div
      layout="position"
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: dimmed ? 0.32 : 1, y: 0 }}
      transition={{ duration: 0.38, ease: EASE_PREMIUM }}
      onMouseEnter={() => onHoverChange(true)}
      onMouseLeave={() => onHoverChange(false)}
      className="min-w-0"
    >
      <div
        role="button"
        tabIndex={0}
        data-testid={`graph-node-${node.id}`}
        data-state={node.state}
        onClick={onSelect}
        onKeyDown={(event) => {
          if (event.key === "Enter" || event.key === " ") {
            event.preventDefault();
            onSelect();
          }
        }}
        className={cn(
          "flex h-full min-h-[126px] cursor-pointer flex-col justify-between rounded-lg border bg-card p-3.5 text-left transition-[border-color,box-shadow,background-color] duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
          NODE_STATE_CLASS[node.state],
          selected && "ring-2 ring-primary ring-offset-2 ring-offset-background",
          !selected && highlighted && "border-primary/70",
        )}
      >
        {/* Top row: kind & state */}
        <div className="flex items-center justify-between gap-2">
          <span className="flex min-w-0 items-center gap-1.5 font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
            <KindIcon className="size-3.5 shrink-0" aria-hidden="true" />
            <span className="truncate">{NODE_KIND_LABEL[node.kind]}</span>
          </span>
          <span
            className={cn(
              "inline-flex shrink-0 items-center gap-1 font-mono text-[10px] font-medium uppercase tracking-wider",
              NODE_STATE_TEXT[node.state],
            )}
          >
            <StateIcon className="size-3.5" aria-hidden="true" />
            {stateLabel(node.state)}
          </span>
        </div>

        {/* Middle: label, resource path & reason */}
        <div className="my-2.5 min-w-0 space-y-1">
          <p className="truncate text-sm font-semibold text-foreground" title={node.label}>
            {node.label}
          </p>
          <p className="truncate font-mono text-[11px] text-muted-foreground" title={node.sublabel}>
            {node.sublabel}
          </p>
          {node.reasonCode ? (
            <p
              data-testid={`graph-node-reason-${node.id}`}
              className={cn("truncate font-mono text-[11px] font-medium", NODE_STATE_TEXT[node.state])}
              title={node.reasonCode}
            >
              reason: {node.reasonCode}
            </p>
          ) : null}
        </div>

        {/* Bottom: incoming source link + stats */}
        <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-1 border-t border-border/60 pt-2 font-mono text-[10px] tabular-nums text-muted-foreground">
          {primaryEdge ? (
            <button
              type="button"
              data-testid={`graph-edge-${primaryEdge.id}`}
              data-state={primaryEdge.state}
              onClick={(event) => {
                event.stopPropagation();
                onSelectEdge(primaryEdge.id);
              }}
              className="inline-flex max-w-full items-center gap-1 truncate rounded px-1 py-0.5 text-left transition-colors hover:bg-muted hover:text-foreground"
              title={`Inspect connection from ${primaryEdge.source} to ${primaryEdge.target}`}
            >
              <ArrowRight className="size-2.5 shrink-0" aria-hidden="true" />
              <span className="truncate">
                from {primaryEdge.source}
                {incomingEdges.length > 1 ? ` +${incomingEdges.length - 1}` : ""}
              </span>
            </button>
          ) : (
            <span>root</span>
          )}
          <span className="shrink-0">
            {node.decisionCount > 0 ? `${node.allowCount}✓ ${node.denyCount}✕` : "no decisions"}
            {node.tokenBytes !== null ? ` · ${formatBytes(node.tokenBytes)}` : ""}
          </span>
        </div>
      </div>
    </motion.div>
  );
}

export interface DelegationGraphProps {
  graph: LiveGraph;
  selectedNodeId: string | null;
  selectedEdgeId: string | null;
  onSelectNode: (nodeId: string | null) => void;
  onSelectEdge: (edgeId: string | null) => void;
  title?: string;
  emptyHint?: string;
}

export function DelegationGraph({
  graph,
  selectedNodeId,
  selectedEdgeId,
  onSelectNode,
  onSelectEdge,
  title,
  emptyHint = "Events will appear here as playback reveals them.",
}: DelegationGraphProps) {
  const [listView, setListView] = useState(false);
  const [stateFilter, setStateFilter] = useState<StateFilter>("all");
  const [hoveredNodeId, setHoveredNodeId] = useState<string | null>(null);

  const nodes = useMemo(() => sortedGraphNodes(graph), [graph]);
  const edges = useMemo(() => sortedGraphEdges(graph), [graph]);

  const incomingByTarget = useMemo(() => {
    const map = new Map<string, LiveEdge[]>();
    for (const edge of edges) {
      const list = map.get(edge.target);
      if (list) list.push(edge);
      else map.set(edge.target, [edge]);
    }
    return map;
  }, [edges]);

  const counts = useMemo(() => {
    let denied = 0;
    let allowed = 0;
    let revoked = 0;
    for (const node of nodes) {
      if (node.state === "denied") denied += 1;
      else if (node.state === "allowed") allowed += 1;
      else if (node.state === "revoked") revoked += 1;
    }
    return { denied, allowed, revoked };
  }, [nodes]);

  const filteredNodes = useMemo(() => {
    if (stateFilter === "all") return nodes;
    return nodes.filter((node) => node.state === stateFilter);
  }, [nodes, stateFilter]);

  const stages = useMemo(() => groupIntoStages(filteredNodes), [filteredNodes]);

  const focusNodeId = hoveredNodeId ?? selectedNodeId;
  const lineage = useMemo(() => buildLineageSet(focusNodeId, edges), [focusNodeId, edges]);

  return (
    <section
      aria-label={title ?? "Delegation graph"}
      data-testid="delegation-graph"
      className="flex flex-col overflow-hidden rounded-lg border border-border bg-card"
    >
      {/* Header & filters */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-4 py-3">
        <div className="flex flex-wrap items-center gap-2.5 text-xs text-muted-foreground">
          <span className="flex items-center gap-1.5 font-medium text-foreground">
            <Network className="size-4 text-primary" aria-hidden="true" />
            {title ?? "Delegation flow"}
          </span>
          <span className="font-mono text-[11px] tabular-nums">
            {nodes.length} nodes · {edges.length} links
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {!listView && nodes.length > 0 ? (
            <div className="flex items-center rounded-md border border-border bg-background p-0.5 text-[11px]">
              {(
                [
                  { id: "all", label: `All (${nodes.length})` },
                  { id: "denied", label: `Denied (${counts.denied})` },
                  { id: "allowed", label: `Allowed (${counts.allowed})` },
                  ...(counts.revoked > 0
                    ? [{ id: "revoked" as const, label: `Revoked (${counts.revoked})` }]
                    : []),
                ] as Array<{ id: StateFilter; label: string }>
              ).map((option) => (
                <button
                  key={option.id}
                  type="button"
                  onClick={() => setStateFilter(option.id)}
                  aria-pressed={stateFilter === option.id}
                  className={cn(
                    "rounded px-2 py-0.5 font-mono transition-colors",
                    stateFilter === option.id
                      ? "bg-muted font-medium text-foreground"
                      : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  {option.label}
                </button>
              ))}
            </div>
          ) : null}

          <Button
            type="button"
            variant="ghost"
            size="sm"
            aria-pressed={listView}
            onClick={() => setListView((value) => !value)}
            className="h-7 gap-1.5 px-2 text-[11px]"
          >
            <ListTree className="size-3.5" aria-hidden="true" />
            {listView ? "Flow view" : "Accessible list view"}
          </Button>
        </div>
      </div>

      {/* Body */}
      {nodes.length === 0 ? (
        <div
          data-testid="graph-empty"
          className="flex min-h-[340px] items-center justify-center px-6 text-center text-sm text-muted-foreground"
        >
          {emptyHint}
        </div>
      ) : listView ? (
        <div data-testid="graph-list-view" className="max-h-[600px] space-y-5 overflow-auto p-4">
          <div>
            <h4 className="mb-2 font-mono text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
              Nodes
            </h4>
            <ul className="space-y-1.5">
              {nodes.map((node) => {
                const Icon = NODE_STATE_ICON[node.state];
                return (
                  <li key={node.id}>
                    <button
                      type="button"
                      onClick={() => onSelectNode(node.id)}
                      className={cn(
                        "flex w-full items-center justify-between gap-3 rounded-md border px-3 py-2 text-left text-xs",
                        NODE_STATE_CLASS[node.state],
                        node.id === selectedNodeId && "ring-2 ring-ring",
                      )}
                    >
                      <span className="min-w-0">
                        <span className="block truncate font-medium text-foreground">
                          {node.label}
                        </span>
                        <span className="block truncate font-mono text-[10px] text-muted-foreground">
                          {NODE_KIND_LABEL[node.kind]} · {node.sublabel}
                        </span>
                      </span>
                      <span
                        className={cn(
                          "inline-flex shrink-0 items-center gap-1 font-mono text-[10px] uppercase",
                          NODE_STATE_TEXT[node.state],
                        )}
                      >
                        <Icon className="size-3" aria-hidden="true" />
                        {stateLabel(node.state)}
                        {node.reasonCode ? ` · ${node.reasonCode}` : ""}
                      </span>
                    </button>
                  </li>
                );
              })}
            </ul>
          </div>
          <div>
            <h4 className="mb-2 font-mono text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
              Delegations and invocations
            </h4>
            <ul className="space-y-1.5">
              {edges.map((edge) => {
                const Icon = NODE_STATE_ICON[edge.state];
                return (
                  <li key={edge.id}>
                    <button
                      type="button"
                      onClick={() => onSelectEdge(edge.id)}
                      className={cn(
                        "flex w-full items-center justify-between gap-3 rounded-md border px-3 py-2 text-left text-xs",
                        NODE_STATE_CLASS[edge.state],
                        edge.id === selectedEdgeId && "ring-2 ring-ring",
                      )}
                    >
                      <span className="min-w-0">
                        <span className="block truncate font-medium text-foreground">
                          {edge.label}
                        </span>
                        <span className="block truncate font-mono text-[10px] text-muted-foreground">
                          {edge.source} → {edge.target}
                        </span>
                      </span>
                      <span
                        className={cn(
                          "inline-flex shrink-0 items-center gap-1 font-mono text-[10px] uppercase",
                          NODE_STATE_TEXT[edge.state],
                        )}
                      >
                        <Icon className="size-3" aria-hidden="true" />
                        {stateLabel(edge.state)}
                        {edge.reasonCode ? ` · ${edge.reasonCode}` : ""}
                      </span>
                    </button>
                  </li>
                );
              })}
            </ul>
          </div>
        </div>
      ) : stages.length === 0 ? (
        <div className="flex min-h-[240px] items-center justify-center px-6 text-sm text-muted-foreground">
          No nodes match the selected filter.
        </div>
      ) : (
        <div className="space-y-0 p-4 sm:p-5">
          {stages.map((stage, stageIndex) => (
            <div key={stage.key}>
              {stageIndex > 0 ? (
                <div
                  aria-hidden="true"
                  className="flex items-center gap-3 py-3 text-muted-foreground/60"
                >
                  <div className="h-px flex-1 bg-border" />
                  <ArrowDown className="size-3.5 shrink-0" />
                  <div className="h-px flex-1 bg-border" />
                </div>
              ) : null}

              <div className="grid gap-4 lg:grid-cols-[140px_minmax(0,1fr)]">
                {/* Left stage label column */}
                <div className="flex flex-row items-baseline justify-between lg:flex-col lg:justify-start lg:pt-2">
                  <span className="font-mono text-[11px] font-semibold uppercase tracking-wider text-foreground">
                    {stage.label}
                  </span>
                  <span className="text-[11px] text-muted-foreground">{stage.hint}</span>
                </div>

                {/* Stage cards grid: zero overlap guaranteed by CSS Grid */}
                <div
                  className={cn(
                    "grid gap-3",
                    stage.nodes.length === 1
                      ? "grid-cols-1 max-w-md"
                      : "grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-4",
                  )}
                >
                  {stage.nodes.map((node) => {
                    const incoming = incomingByTarget.get(node.id) ?? [];
                    const isSelected = node.id === selectedNodeId;
                    const inLineage = lineage ? lineage.has(node.id) : false;
                    const dimmed = lineage !== null && !inLineage;
                    const highlighted = lineage !== null && inLineage;

                    return (
                      <StageCard
                        key={node.id}
                        node={node}
                        incomingEdges={incoming}
                        selected={isSelected}
                        dimmed={dimmed}
                        highlighted={highlighted}
                        onSelect={() => onSelectNode(node.id)}
                        onSelectEdge={onSelectEdge}
                        onHoverChange={(hovered) =>
                          setHoveredNodeId(hovered ? node.id : null)
                        }
                      />
                    );
                  })}
                </div>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Quiet bottom legend */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border bg-muted/20 px-4 py-2 text-[11px] text-muted-foreground">
        <span className="hidden sm:inline">
          Hover any card to trace its parent and child chain. Click to inspect details.
        </span>
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[10px]">
          {(["valid", "allowed", "denied", "revoked", "attacker"] as EntityState[]).map((state) => {
            const Icon = NODE_STATE_ICON[state];
            return (
              <span key={state} className="inline-flex items-center gap-1">
                <Icon className={cn("size-3", NODE_STATE_TEXT[state])} aria-hidden="true" />
                {stateLabel(state)}
              </span>
            );
          })}
        </div>
      </div>
    </section>
  );
}

export function GraphDecisionTicker({ graph }: { graph: LiveGraph }) {
  const last = graph.lastDecision;
  if (!last) {
    return (
      <Badge variant="outline" className="font-mono text-[10px] font-normal text-muted-foreground">
        No decisions revealed yet
      </Badge>
    );
  }
  return (
    <Badge
      variant="outline"
      className={cn(
        "gap-1 font-mono text-[10px] font-normal",
        last.decision === "deny" && last.outcome !== "FP"
          ? "border-allow/60 text-allow"
          : last.outcome === "FP"
            ? "border-deny/60 text-deny"
            : last.outcome === "FN"
              ? "border-attacker/60 text-attacker"
              : "border-border text-muted-foreground",
      )}
    >
      {last.decision === "allow" ? "ALLOW" : last.decision === "deny" ? "DENY" : "N/A"} ·{" "}
      {last.reasonCode} · {last.outcome}
      {last.latencyNs !== null ? ` · ${formatLatency(last.latencyNs)}` : ""}
    </Badge>
  );
}
