import { graphlib, layout as dagreLayout } from "dagre";

export const NODE_WIDTH = 264;
export const NODE_HEIGHT = 116;
export const NODE_GAP_X = 96;
export const RANK_GAP_Y = 160;
export const EDGE_GAP = 48;
export const LAYOUT_MARGIN = 56;

export interface LayoutNodeInput {
  id: string;
  width?: number;
  height?: number;
}

export interface LayoutEdgeInput {
  id?: string;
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
 * Systematic top-down layered layout for the delegation graph.
 *
 * Uses dagre (`network-simplex`) for optimal rank assignment and crossing
 * minimisation, then runs a deterministic post-pass that:
 *   1. Enforces strict horizontal spacing (`NODE_GAP_X`) between siblings.
 *   2. Enforces strict vertical corridor spacing (`RANK_GAP_Y`) between ranks.
 *   3. Centers every rank symmetrically so the graph uses the canvas cleanly.
 */
export function layoutGraph(
  nodes: readonly LayoutNodeInput[],
  edges: readonly LayoutEdgeInput[],
): LayoutResult {
  if (nodes.length === 0) {
    return {};
  }

  const graph = new graphlib.Graph();
  graph.setGraph({
    rankdir: "TB",
    ranker: "network-simplex",
    nodesep: NODE_GAP_X,
    ranksep: RANK_GAP_Y,
    edgesep: EDGE_GAP,
    marginx: LAYOUT_MARGIN,
    marginy: LAYOUT_MARGIN,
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

  const raw: LayoutResult = {};
  for (const node of nodes) {
    const width = node.width ?? NODE_WIDTH;
    const height = node.height ?? NODE_HEIGHT;
    const positioned = graph.node(node.id) as { x?: number; y?: number } | undefined;
    const x = positioned?.x ?? 0;
    const y = positioned?.y ?? 0;
    raw[node.id] = { x: x - width / 2, y: y - height / 2, width, height };
  }

  // Group nodes into rank rows by vertical center (tolerance handles custom heights).
  const sortedByY = nodes
    .map((node) => ({ id: node.id, pos: raw[node.id]! }))
    .sort((a, b) => a.pos.y + a.pos.height / 2 - (b.pos.y + b.pos.height / 2));

  const ranks: Array<Array<{ id: string; pos: NodePosition }>> = [];
  for (const item of sortedByY) {
    const centerY = item.pos.y + item.pos.height / 2;
    const current = ranks[ranks.length - 1];
    if (!current) {
      ranks.push([item]);
      continue;
    }
    const refCenterY = current[0]!.pos.y + current[0]!.pos.height / 2;
    if (Math.abs(centerY - refCenterY) < Math.max(current[0]!.pos.height, item.pos.height) * 0.5) {
      current.push(item);
    } else {
      ranks.push([item]);
    }
  }

  // Enforce strict horizontal separation within each rank and vertical corridors between ranks.
  const result: LayoutResult = {};
  let maxRowWidth = 0;
  const rowWidths: number[] = [];

  for (const rank of ranks) {
    rank.sort((a, b) => a.pos.x - b.pos.x || a.id.localeCompare(b.id));
    let total = 0;
    for (let i = 0; i < rank.length; i += 1) {
      total += rank[i]!.pos.width;
      if (i > 0) {
        total += NODE_GAP_X;
      }
    }
    rowWidths.push(total);
    maxRowWidth = Math.max(maxRowWidth, total);
  }

  let cursorY = LAYOUT_MARGIN;
  for (let r = 0; r < ranks.length; r += 1) {
    const rank = ranks[r]!;
    const rowWidth = rowWidths[r]!;
    const maxHeight = Math.max(...rank.map((item) => item.pos.height));
    let cursorX = LAYOUT_MARGIN + (maxRowWidth - rowWidth) / 2;

    for (const item of rank) {
      result[item.id] = {
        x: cursorX,
        y: cursorY + (maxHeight - item.pos.height) / 2,
        width: item.pos.width,
        height: item.pos.height,
      };
      cursorX += item.pos.width + NODE_GAP_X;
    }

    cursorY += maxHeight + RANK_GAP_Y;
  }

  return result;
}

export interface EdgeLabelOffset {
  dx: number;
  dy: number;
}

/**
 * Computes deterministic vertical/horizontal label offsets so edge pills that
 * share a similar midpoint corridor never stack on top of one another.
 */
export function computeEdgeLabelOffsets(
  edges: readonly LayoutEdgeInput[],
  layout: LayoutResult,
): Record<string, EdgeLabelOffset> {
  const buckets = new Map<string, string[]>();
  const offsets: Record<string, EdgeLabelOffset> = {};

  for (const edge of edges) {
    const key = edge.id ?? `${edge.source}->${edge.target}`;
    const src = layout[edge.source];
    const tgt = layout[edge.target];
    if (!src || !tgt) {
      offsets[key] = { dx: 0, dy: 0 };
      continue;
    }
    const midX = (src.x + src.width / 2 + tgt.x + tgt.width / 2) / 2;
    const midY = (src.y + src.height + tgt.y) / 2;
    const bucketKey = `${Math.round(midY / 80)}:${Math.round(midX / 180)}`;
    const list = buckets.get(bucketKey);
    if (list) {
      list.push(key);
    } else {
      buckets.set(bucketKey, [key]);
    }
  }

  const VERTICAL_STEP = 38;
  for (const list of buckets.values()) {
    if (list.length === 1) {
      offsets[list[0]!] = { dx: 0, dy: 0 };
      continue;
    }
    const mid = (list.length - 1) / 2;
    for (let i = 0; i < list.length; i += 1) {
      const slot = i - mid;
      offsets[list[i]!] = {
        dx: 0,
        dy: slot * VERTICAL_STEP,
      };
    }
  }

  return offsets;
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
