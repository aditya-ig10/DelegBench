import "@xyflow/react/dist/style.css";

import {
  Background,
  BaseEdge,
  Controls,
  EdgeLabelRenderer,
  Handle,
  MarkerType,
  Position,
  ReactFlow,
  getBezierPath,
  type Edge,
  type EdgeProps,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import {
  GitBranch,
  KeyRound,
  ListTree,
  Network,
  ShieldCheck,
  Sparkles,
  type LucideIcon,
} from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { formatBytes, formatLatency } from "../event-model";
import {
  AUTHORITY_NODE_ID,
  GATEWAY_NODE_ID,
  graphTopologyKey,
  sortedGraphEdges,
  sortedGraphNodes,
  stateLabel,
  type LiveEdge,
  type LiveGraph,
  type LiveNode,
} from "../graph-model";
import {
  EDGE_STATE_COLOR,
  NODE_STATE_CLASS,
  NODE_STATE_ICON,
  NODE_STATE_TEXT,
} from "../state-presentation";
import { layoutGraph } from "../layout";
import type { EntityState } from "../types";
import { cn } from "@/lib/utils";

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

type LiveNodeData = { node: LiveNode } & Record<string, unknown>;
type LiveEdgeData = {
  edge: LiveEdge;
  onSelectEdge: (id: string) => void;
} & Record<string, unknown>;

type LiveNodeType = Node<LiveNodeData, "liveNode">;
type LiveEdgeType = Edge<LiveEdgeData, "liveEdge">;

function LiveNodeCard({ data, selected }: NodeProps<LiveNodeType>) {
  const node = data.node;
  const StateIcon = NODE_STATE_ICON[node.state];
  const KindIcon = NODE_KIND_ICON[node.kind];
  const isGateway = node.id === GATEWAY_NODE_ID;
  const isAuthority = node.id === AUTHORITY_NODE_ID;
  return (
    <div
      data-testid={`graph-node-${node.id}`}
      data-state={node.state}
      title={node.reasonCode ? `Reason: ${node.reasonCode}` : undefined}
      className={cn(
        "w-[236px] rounded-lg border px-3 py-2 text-left shadow-sm transition-colors",
        NODE_STATE_CLASS[node.state],
        selected && "ring-2 ring-ring ring-offset-1 ring-offset-background",
        isGateway && "border-vdap/60",
        isAuthority && "border-double",
      )}
    >
      <Handle type="target" position={Position.Top} className="!size-1.5 !border-0 !bg-border" />
      <div className="flex items-center justify-between gap-2">
        <span className="flex min-w-0 items-center gap-1.5 font-mono text-[9px] uppercase tracking-[0.12em] text-muted-foreground">
          <KindIcon className="size-3 shrink-0" aria-hidden="true" />
          <span className="truncate">{NODE_KIND_LABEL[node.kind]}</span>
        </span>
        <span
          className={cn(
            "inline-flex shrink-0 items-center gap-1 font-mono text-[9px] font-medium uppercase tracking-wider",
            NODE_STATE_TEXT[node.state],
          )}
        >
          <StateIcon className="size-3" aria-hidden="true" />
          {stateLabel(node.state)}
        </span>
      </div>
      <div className="mt-1 truncate text-xs font-medium text-foreground" title={node.label}>
        {node.label}
      </div>
      <div className="truncate font-mono text-[10px] text-muted-foreground" title={node.sublabel}>
        {node.sublabel}
      </div>
      {node.reasonCode ? (
        <div
          data-testid={`graph-node-reason-${node.id}`}
          className={cn(
            "mt-1 truncate font-mono text-[10px]",
            NODE_STATE_TEXT[node.state],
          )}
          title={node.reasonCode}
        >
          {node.reasonCode}
        </div>
      ) : null}
      <div className="mt-1.5 flex items-center justify-between font-mono text-[10px] tabular-nums text-muted-foreground">
        <span>
          {node.decisionCount > 0
            ? `${node.allowCount} allow · ${node.denyCount} deny`
            : "no decisions yet"}
        </span>
        <span>{node.tokenBytes !== null ? formatBytes(node.tokenBytes) : node.depth !== null ? `depth ${node.depth}` : ""}</span>
      </div>
      <Handle type="source" position={Position.Bottom} className="!size-1.5 !border-0 !bg-border" />
    </div>
  );
}

function LiveEdgeView({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  sourcePosition,
  targetPosition,
  data,
  selected,
  markerEnd,
}: EdgeProps<LiveEdgeType>) {
  const edge = data?.edge;
  if (!edge) {
    return null;
  }
  const [path, labelX, labelY] = getBezierPath({
    sourceX,
    sourceY,
    sourcePosition,
    targetX,
    targetY,
    targetPosition,
  });
  const color = EDGE_STATE_COLOR[edge.state];
  const StateIcon = NODE_STATE_ICON[edge.state];
  const label = edge.label;
  return (
    <>
      <BaseEdge
        id={id}
        data-testid={`graph-edge-path-${edge.id}`}
        data-state={edge.state}
        data-reason={edge.reasonCode ?? ""}
        path={path}
        markerEnd={markerEnd}
        style={{
          stroke: color,
          strokeWidth: selected ? 2.5 : edge.state === "valid" ? 1.25 : 2,
          strokeDasharray: edge.state === "denied" ? "6 4" : undefined,
        }}
      />
      <EdgeLabelRenderer>
        <button
          type="button"
          data-testid={`graph-edge-${edge.id}`}
          data-state={edge.state}
          title={
            edge.reasonCode
              ? `${stateLabel(edge.state)} · reason ${edge.reasonCode}`
              : `${stateLabel(edge.state)} · ${label}`
          }
          onClick={(event) => {
            event.stopPropagation();
            data?.onSelectEdge(edge.id);
          }}
          style={{
            transform: `translate(-50%, -50%) translate(${labelX}px, ${labelY}px)`,
            pointerEvents: "all",
          }}
          className={cn(
            "nodrag nopan absolute max-w-[210px] rounded border border-border bg-card px-1.5 py-0.5 font-mono text-[9px] leading-tight text-foreground shadow-xs transition-colors hover:border-ring",
            selected && "ring-2 ring-ring",
          )}
        >
          <span className="flex items-center gap-1">
            <StateIcon className={cn("size-2.5 shrink-0", NODE_STATE_TEXT[edge.state])} aria-hidden="true" />
            <span className="truncate">{label}</span>
          </span>
          {edge.reasonCode ? (
            <span className={cn("mt-0.5 block truncate font-medium", NODE_STATE_TEXT[edge.state])}>
              {edge.reasonCode}
            </span>
          ) : null}
          {edge.decisionCount > 0 ? (
            <span className="mt-0.5 block text-[8px] tabular-nums text-muted-foreground">
              {edge.allowCount} allow · {edge.denyCount} deny
            </span>
          ) : null}
        </button>
      </EdgeLabelRenderer>
    </>
  );
}

const nodeTypes = { liveNode: LiveNodeCard };
const edgeTypes = { liveEdge: LiveEdgeView };

function markerFor(state: EntityState): MarkerType {
  return state === "denied" ? MarkerType.ArrowClosed : MarkerType.Arrow;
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
  const flowInstance = useRef<{ fitView: (options?: { padding?: number; duration?: number }) => void } | null>(
    null,
  );
  const nodes = useMemo(() => sortedGraphNodes(graph), [graph]);
  const edges = useMemo(() => sortedGraphEdges(graph), [graph]);
  const topologyKey = useMemo(() => graphTopologyKey(graph), [graph]);

  const laidOut = useMemo(() => {
    return layoutGraph(
      nodes.map((node) => ({ id: node.id })),
      edges.map((edge) => ({ source: edge.source, target: edge.target })),
    );
  }, [nodes, edges]);

  const flowNodes = useMemo<LiveNodeType[]>(
    () =>
      nodes.map((node) => {
        const position = laidOut[node.id] ?? { x: 0, y: 0 };
        return {
          id: node.id,
          type: "liveNode",
          position: { x: position.x, y: position.y },
          data: { node },
          selected: node.id === selectedNodeId,
          draggable: false,
          connectable: false,
        };
      }),
    [nodes, laidOut, selectedNodeId],
  );

  const flowEdges = useMemo<LiveEdgeType[]>(
    () =>
      edges.map((edge) => ({
        id: edge.id,
        type: "liveEdge",
        source: edge.source,
        target: edge.target,
        selected: edge.id === selectedEdgeId,
        data: { edge, onSelectEdge: (id: string) => onSelectEdge(id) },
        markerEnd: {
          type: markerFor(edge.state),
          color: EDGE_STATE_COLOR[edge.state],
        },
      })),
    [edges, selectedEdgeId, onSelectEdge],
  );

  useEffect(() => {
    if (nodes.length === 0) {
      return;
    }
    const handle = window.setTimeout(() => {
      flowInstance.current?.fitView({ padding: 0.18, duration: 180 });
    }, 60);
    return () => window.clearTimeout(handle);
  }, [topologyKey, nodes.length, listView]);

  const handleInit = (instance: { fitView: (options?: { padding?: number }) => void }) => {
    flowInstance.current = instance;
  };

  return (
    <section
      aria-label={title ?? "Delegation graph"}
      data-testid="delegation-graph"
      className="relative min-h-[420px] overflow-hidden rounded-lg border border-border/80 bg-card"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/70 px-3 py-2">
        <div className="flex items-center gap-2 text-xs text-muted-foreground">
          <Network className="size-3.5 text-vdap" aria-hidden="true" />
          <span className="font-medium text-foreground">{title ?? "Delegation graph"}</span>
          <span className="hidden font-mono text-[10px] tabular-nums sm:inline">
            {nodes.length} nodes · {edges.length} edges
          </span>
        </div>
        <Button
          type="button"
          variant="ghost"
          size="sm"
          aria-pressed={listView}
          onClick={() => setListView((value) => !value)}
          className="h-7 gap-1.5 px-2 text-[11px]"
        >
          <ListTree className="size-3.5" aria-hidden="true" />
          {listView ? "Graph view" : "Accessible list view"}
        </Button>
      </div>

      {nodes.length === 0 ? (
        <div
          data-testid="graph-empty"
          className="flex min-h-[380px] items-center justify-center px-6 text-center text-xs leading-relaxed text-muted-foreground"
        >
          {emptyHint}
        </div>
      ) : listView ? (
        <div
          data-testid="graph-list-view"
          className="max-h-[520px] space-y-4 overflow-auto p-3"
        >
          <div>
            <h4 className="mb-1.5 font-mono text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
              Nodes
            </h4>
            <ul className="space-y-1">
              {nodes.map((node) => {
                const Icon = NODE_STATE_ICON[node.state];
                return (
                  <li key={node.id}>
                    <button
                      type="button"
                      onClick={() => onSelectNode(node.id)}
                      className={cn(
                        "flex w-full items-center justify-between gap-3 rounded-md border px-2.5 py-1.5 text-left text-xs",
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
            <h4 className="mb-1.5 font-mono text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
              Delegations and invocations
            </h4>
            <ul className="space-y-1">
              {edges.map((edge) => {
                const Icon = NODE_STATE_ICON[edge.state];
                return (
                  <li key={edge.id}>
                    <button
                      type="button"
                      onClick={() => onSelectEdge(edge.id)}
                      className={cn(
                        "flex w-full items-center justify-between gap-3 rounded-md border px-2.5 py-1.5 text-left text-xs",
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
      ) : (
        <div className="h-[520px] w-full" role="application" aria-label="Interactive delegation graph">
          <ReactFlow<LiveNodeType, LiveEdgeType>
            nodes={flowNodes}
            edges={flowEdges}
            nodeTypes={nodeTypes}
            edgeTypes={edgeTypes}
            onInit={handleInit}
            onNodeClick={(_, node) => onSelectNode(node.id)}
            onEdgeClick={(_, edge) => onSelectEdge(edge.id)}
            onPaneClick={() => {
              onSelectNode(null);
            }}
            nodesDraggable={false}
            nodesConnectable={false}
            elementsSelectable
            fitView
            fitViewOptions={{ padding: 0.18 }}
            minZoom={0.2}
            maxZoom={1.6}
            proOptions={{ hideAttribution: true }}
          >
            <Background gap={24} size={1} color="var(--border)" />
            <Controls showInteractive={false} className="!border-border !bg-card !shadow-sm" />
          </ReactFlow>
        </div>
      )}

      <div
        aria-hidden="true"
        className="pointer-events-none absolute bottom-2 left-1/2 hidden -translate-x-1/2 items-center gap-3 rounded-full border border-border/70 bg-card/90 px-3 py-1 font-mono text-[9px] text-muted-foreground backdrop-blur-sm lg:flex"
      >
        {(["valid", "allowed", "denied", "revoked", "attacker"] as EntityState[]).map((state) => {
          const Icon = NODE_STATE_ICON[state];
          return (
            <span key={state} className="inline-flex items-center gap-1">
              <Icon className={cn("size-2.5", NODE_STATE_TEXT[state])} />
              {stateLabel(state)}
            </span>
          );
        })}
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
