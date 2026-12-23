import { describe, expect, it } from "vitest";

import {
  NODE_GAP_X,
  NODE_HEIGHT,
  NODE_WIDTH,
  RANK_GAP_Y,
  computeEdgeLabelOffsets,
  layoutBounds,
  layoutGraph,
  type NodePosition,
} from "../layout";

function overlaps(a: NodePosition, b: NodePosition): boolean {
  return (
    a.x < b.x + b.width &&
    a.x + a.width > b.x &&
    a.y < b.y + b.height &&
    a.y + a.height > b.y
  );
}

describe("layoutGraph", () => {
  const nodes = [{ id: "authority" }, { id: "link-0000" }, { id: "link-0001" }, { id: "gateway" }];
  const edges = [
    { source: "authority", target: "link-0000" },
    { source: "link-0000", target: "link-0001" },
    { source: "link-0001", target: "gateway" },
  ];

  it("positions every node with default dimensions", () => {
    const result = layoutGraph(nodes, edges);
    expect(Object.keys(result).sort()).toEqual(["authority", "gateway", "link-0000", "link-0001"]);
    for (const id of Object.keys(result)) {
      expect(result[id]?.width).toBe(NODE_WIDTH);
      expect(result[id]?.height).toBe(NODE_HEIGHT);
      expect(Number.isFinite(result[id]?.x)).toBe(true);
      expect(Number.isFinite(result[id]?.y)).toBe(true);
    }
  });

  it("ranks parents above children in a top-down layout", () => {
    const result = layoutGraph(nodes, edges);
    expect(result.authority!.y).toBeLessThan(result["link-0000"]!.y);
    expect(result["link-0000"]!.y).toBeLessThan(result["link-0001"]!.y);
    expect(result["link-0001"]!.y).toBeLessThan(result.gateway!.y);
  });

  it("never overlaps nodes and preserves minimum horizontal and vertical gaps", () => {
    const wideNodes = [
      { id: "authority" },
      { id: "c1" },
      { id: "c2" },
      { id: "c3" },
      { id: "c4" },
      { id: "g1" },
      { id: "gateway" },
    ];
    const wideEdges = [
      { id: "e1", source: "authority", target: "c1" },
      { id: "e2", source: "authority", target: "c2" },
      { id: "e3", source: "authority", target: "c3" },
      { id: "e4", source: "authority", target: "c4" },
      { id: "e5", source: "c1", target: "g1" },
      { id: "e6", source: "c2", target: "g1" },
      { id: "e7", source: "c3", target: "gateway" },
      { id: "e8", source: "c4", target: "gateway" },
      { id: "e9", source: "g1", target: "gateway" },
    ];
    const result = layoutGraph(wideNodes, wideEdges);
    const items = Object.entries(result);

    for (let i = 0; i < items.length; i += 1) {
      for (let j = i + 1; j < items.length; j += 1) {
        const [, a] = items[i]!;
        const [, b] = items[j]!;
        expect(overlaps(a, b)).toBe(false);
        if (Math.abs(a.y - b.y) < 1) {
          const gap = Math.max(a.x - (b.x + b.width), b.x - (a.x + a.width));
          expect(gap).toBeGreaterThanOrEqual(NODE_GAP_X);
        } else {
          const vGap = Math.max(a.y - (b.y + b.height), b.y - (a.y + a.height));
          expect(vGap).toBeGreaterThanOrEqual(RANK_GAP_Y);
        }
      }
    }

    const offsets = computeEdgeLabelOffsets(wideEdges, result);
    expect(Object.keys(offsets).sort()).toEqual(wideEdges.map((edge) => edge.id).sort());
  });

  it("ignores edges that reference unknown nodes and respects custom sizes", () => {
    const result = layoutGraph(
      [
        { id: "a", width: 100, height: 40 },
        { id: "b" },
      ],
      [{ source: "a", target: "missing" }],
    );
    expect(result.a?.width).toBe(100);
    expect(result.a?.height).toBe(40);
    expect(result.b).toBeDefined();
  });

  it("is deterministic for identical input", () => {
    expect(layoutGraph(nodes, edges)).toEqual(layoutGraph(nodes, edges));
  });

  it("computes bounds and returns null for an empty layout", () => {
    const result = layoutGraph(nodes, edges);
    const bounds = layoutBounds(result);
    expect(bounds).not.toBeNull();
    expect(bounds!.maxX).toBeGreaterThan(bounds!.minX);
    expect(bounds!.maxY).toBeGreaterThan(bounds!.minY);
    expect(layoutBounds({})).toBeNull();
  });
});
