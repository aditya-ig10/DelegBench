import { graphlib, layout as dagreLayout } from "dagre";

export const NODE_WIDTH = 236;
export const NODE_HEIGHT = 92;

export interface LayoutNodeInput {
  id: string;
  width?: number;
  height?: number;
}

export interface LayoutEdgeInput {
  source: string;
  target: string;
}

export interface NodePosition {
  x: number;
  y: number;
  width: number;
  height: number;
}

export type LayoutResult = Record<string, NodePosition>;

/**
 * Top-down layered layout for the delegation graph. Pure and deterministic so it
 * can be memoised on graph topology and unit tested without a DOM.
 */
export function layoutGraph(
  nodes: readonly LayoutNodeInput[],
  edges: readonly LayoutEdgeInput[],
): LayoutResult {
  const graph = new graphlib.Graph();
  graph.setGraph({
    rankdir: "TB",
    nodesep: 56,
    ranksep: 96,
    marginx: 32,
    marginy: 32,
  });
  graph.setDefaultEdgeLabel(() => ({}));

  for (const node of nodes) {
    graph.setNode(node.id, {
      width: node.width ?? NODE_WIDTH,
      height: node.height ?? NODE_HEIGHT,
    });
  }
  for (const edge of edges) {
    if (graph.hasNode(edge.source) && graph.hasNode(edge.target)) {
      graph.setEdge(edge.source, edge.target);
    }
  }

  dagreLayout(graph);

  const result: LayoutResult = {};
  for (const node of nodes) {
    const width = node.width ?? NODE_WIDTH;
    const height = node.height ?? NODE_HEIGHT;
    const positioned = graph.node(node.id) as { x?: number; y?: number } | undefined;
    const x = positioned?.x ?? 0;
    const y = positioned?.y ?? 0;
    result[node.id] = { x: x - width / 2, y: y - height / 2, width, height };
  }
  return result;
}

export interface Bounds {
  minX: number;
  minY: number;
  maxX: number;
  maxY: number;
}

export function layoutBounds(result: LayoutResult): Bounds | null {
  const entries = Object.values(result);
  if (entries.length === 0) {
    return null;
  }
  let minX = Infinity;
  let minY = Infinity;
  let maxX = -Infinity;
  let maxY = -Infinity;
  for (const item of entries) {
    minX = Math.min(minX, item.x);
    minY = Math.min(minY, item.y);
    maxX = Math.max(maxX, item.x + item.width);
    maxY = Math.max(maxY, item.y + item.height);
  }
  return { minX, minY, maxX, maxY };
}
