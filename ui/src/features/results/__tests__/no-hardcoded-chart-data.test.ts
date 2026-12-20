/// <reference types="node" />

import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

const UI_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../../../..");
const SRC_ROOT = join(UI_ROOT, "src");

const INLINE_DATA_PROP = /\bdata\s*=\s*\{\s*\[/g;
const LITERAL_CHART_POINT =
  /[{[]\s*(?:x|y|value|rate|ratePct|successes|trials|queries|budget|latency|bytes|score)\s*:\s*-?\d+(?:\.\d+)?/g;
const LITERAL_DATA_BINDING =
  /\b(?:const|let|var)\s+\w*(?:Data|Series|Points|Rows|Dataset)\w*\s*=\s*\[/g;

function findSuspiciousChartLiterals(source: string): string[] {
  const hits: string[] = [];
  for (const pattern of [INLINE_DATA_PROP, LITERAL_CHART_POINT, LITERAL_DATA_BINDING]) {
    for (const match of source.matchAll(pattern)) {
      hits.push(match[0]);
    }
  }
  return hits;
}

function walkSourceFiles(directory: string): string[] {
  const files: string[] = [];
  for (const entry of readdirSync(directory)) {
    if (entry === "__tests__") {
      continue;
    }
    const path = join(directory, entry);
    if (statSync(path).isDirectory()) {
      files.push(...walkSourceFiles(path));
    } else if (/\.(?:ts|tsx)$/.test(entry)) {
      files.push(path);
    }
  }
  return files;
}

function chartFiles(): Array<{ path: string; source: string }> {
  return walkSourceFiles(SRC_ROOT)
    .filter((path) => !path.endsWith("/src/components/ui/chart.tsx"))
    .map((path) => ({ path, source: readFileSync(path, "utf8") }))
    .filter(
      ({ source }) =>
        source.includes('from "recharts"') || source.includes("<ChartContainer"),
    );
}

describe("results chart data honesty", () => {
  it("finds the chart source files in ui/src", () => {
    const paths = chartFiles().map((file) => file.path.replace(`${UI_ROOT}/`, ""));
    expect(paths).toContain("src/features/results/FalseDenialTab.tsx");
    expect(paths).toContain("src/features/results/LatencyTab.tsx");
    expect(paths).toContain("src/features/results/AdaptiveTab.tsx");
    expect(paths).toContain("src/features/results/TokenTab.tsx");
  });

  it("rejects planted inline chart data literals", () => {
    expect(findSuspiciousChartLiterals("<LineChart data={[1, 2, 3]} />")).not.toEqual([]);
    expect(
      findSuspiciousChartLiterals("<LineChart data={[{ queries: 10, ratePct: 0.5 }]} />"),
    ).not.toEqual([]);
    expect(
      findSuspiciousChartLiterals("const chartData = [{ x: 1, y: 2 }];"),
    ).not.toEqual([]);
  });

  it("accepts chart data derived from props and summary records", () => {
    const honest = [
      "const rows = useMemo(() => buildRows(summary), [summary]);",
      '<LineChart data={rows} margin={{ top: 8, right: 12 }} />',
      "<XAxis ticks={[0, 0.25, 0.5, 0.75, 1]} />",
    ].join("\n");
    expect(findSuspiciousChartLiterals(honest)).toEqual([]);
  });

  it("contains no hardcoded numeric chart data in ui/src chart files", () => {
    const offenders = chartFiles().flatMap(({ path, source }) =>
      findSuspiciousChartLiterals(source).map(
        (hit) => `${path.replace(`${UI_ROOT}/`, "")}: ${hit}`,
      ),
    );
    expect(offenders).toEqual([]);
  });
});
