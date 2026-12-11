import { describe, expect, it } from "vitest";

import { NODE_HEIGHT, NODE_WIDTH, layoutBounds, layoutGraph } from "../layout";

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
