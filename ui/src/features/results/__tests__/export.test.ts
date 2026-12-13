import { describe, expect, it } from "vitest";

import {
  CSV_COLUMNS,
  SEED_SCOPE_ALL,
  SEED_SCOPE_DERIVED,
  SEED_SCOPE_METADATA_ONLY,
  buildExportFilename,
  buildLatexTable,
  buildResultsCsv,
  buildResultsJson,
  describeSeedScope,
  describeSeedScopeValue,
} from "@/features/results/export";
import { deriveSummaryForSeeds } from "@/features/results/model";

import { DECISIONS, makeSummary } from "./fixtures";

function parseCsv(text: string): Array<Record<string, string>> {
  const lines = text.split("\n");
  const header = lines[0]!.split(",");
  return lines.slice(1).map((line) => {
    const cells = line.split(",");
    const row: Record<string, string> = {};
    header.forEach((column, index) => {
      row[column] = cells[index] ?? "";
    });
    return row;
  });
}

describe("seed scope description", () => {
  const summary = makeSummary();

  it("labels the all-seed view as all_seeds", () => {
    const scope = describeSeedScope(summary, [1, 2]);
    expect(scope.isSubset).toBe(false);
    expect(scope.derivedFromDecisions).toBe(false);
    expect(scope.selectedSeeds).toEqual([1, 2]);
    expect(describeSeedScopeValue(scope)).toBe(SEED_SCOPE_ALL);
    expect(scope.note).toContain("All run seeds selected");
  });

  it("distinguishes derived subsets from metadata-only subsets", () => {
    const derived = describeSeedScope(summary, [1], { derivedFromDecisions: true });
    expect(derived.isSubset).toBe(true);
    expect(derived.derivedFromDecisions).toBe(true);
    expect(describeSeedScopeValue(derived)).toBe(SEED_SCOPE_DERIVED);
    expect(derived.note).toContain("recomputed in the browser");
    expect(derived.note).toContain("p99 latency bootstrap CIs");

    const metadataOnly = describeSeedScope(summary, [1]);
    expect(metadataOnly.isSubset).toBe(true);
    expect(metadataOnly.derivedFromDecisions).toBe(false);
    expect(describeSeedScopeValue(metadataOnly)).toBe(SEED_SCOPE_METADATA_ONLY);
    expect(metadataOnly.note).toContain("export provenance only");
  });
});

describe("CSV export", () => {
  const summary = makeSummary();

  it("keeps fixture decisions consistent with provenance.n_decisions", () => {
    expect(summary.provenance.n_decisions).toBe(DECISIONS.length);
  });

  it("exports all-seed summary metrics with explicit seed_scope", () => {
    const rows = parseCsv(buildResultsCsv(summary, [1, 2]));
    expect(Object.keys(rows[0]!)).toEqual([...CSV_COLUMNS]);
    expect(rows).toHaveLength(2);

    const vdap = rows.find((row) => row.system === "vdap")!;
    expect(vdap.detection_all_rate).toBe("0.8");
    expect(vdap.false_denial_rate).toBe("0.5");
    expect(vdap.audit_complete).toBe("true");
    expect(vdap.audit_ratio).toBe("1");
    expect(vdap.provenance_seeds).toBe("1;2");
    expect(vdap.seed_scope).toBe(SEED_SCOPE_ALL);

    const rfc = rows.find((row) => row.system === "rfc8693")!;
    expect(rfc.reimplementation).toBe("true");
    expect(rfc.audit_complete).toBe("false");
    expect(rfc.audit_ratio).toBe("0.8");
  });

  it("exports derived subset metrics and blanks audit instead of reusing all-seed values", () => {
    const derived = deriveSummaryForSeeds(summary, DECISIONS, [1]);
    const rows = parseCsv(buildResultsCsv(derived, [1], { derivedFromDecisions: true }));
    const vdap = rows.find((row) => row.system === "vdap")!;
    expect(vdap.provenance_seeds).toBe("1");
    expect(vdap.seed_scope).toBe(SEED_SCOPE_DERIVED);
    expect(vdap.detection_all_successes).toBe("3");
    expect(vdap.detection_all_trials).toBe("3");
    expect(vdap.detection_all_rate).toBe("1");
    expect(vdap.detection_in_scope_rate).toBe("1");
    expect(vdap.false_denial_successes).toBe("1");
    expect(vdap.false_denial_trials).toBe("2");
    expect(vdap.audit_complete).toBe("");
    expect(vdap.audit_ratio).toBe("");
  });

  it("labels a metadata-only subset without blanking metrics", () => {
    const rows = parseCsv(buildResultsCsv(summary, [1]));
    const vdap = rows.find((row) => row.system === "vdap")!;
    expect(vdap.seed_scope).toBe(SEED_SCOPE_METADATA_ONLY);
    expect(vdap.detection_all_rate).toBe("0.8");
    expect(vdap.audit_ratio).toBe("1");
    expect(vdap.provenance_seeds).toBe("1");
  });
});

describe("JSON export", () => {
  const summary = makeSummary();

  it("includes summary systems and derived sections with provenance", () => {
    const payload = JSON.parse(buildResultsJson(summary, [1, 2])) as Record<string, unknown>;
    expect(payload.format).toBe("delegbench.results.export.v1");
    expect(payload.seeds).toEqual([1, 2]);
    expect(payload.seed_scope).toMatchObject({
      isSubset: false,
      derivedFromDecisions: false,
    });
    expect(payload.adaptive).toEqual([]);
    const systems = payload.systems as Array<Record<string, unknown>>;
    expect(systems[0]?.audit).toMatchObject({ complete: true, ratio: 1 });
    expect(systems[0]?.revocation).toMatchObject({ events: 2 });
    const derived = payload.derived as Record<string, unknown>;
    const leaderboard = derived.leaderboard as Array<Record<string, unknown>>;
    expect(leaderboard[0]?.auditAvailable).toBe(true);
    expect(derived.capability_matrix).toMatchObject({ rows: expect.any(Array) });
    expect(payload).not.toHaveProperty("not_recomputed");
  });

  it("nulls audit, revocation and adaptive in a derived subset export", () => {
    const derivedSummary = deriveSummaryForSeeds(summary, DECISIONS, [1]);
    const payload = JSON.parse(
      buildResultsJson(derivedSummary, [1], { derivedFromDecisions: true }),
    ) as Record<string, unknown>;
    expect(payload.seeds).toEqual([1]);
    expect(payload.seed_scope).toMatchObject({
      isSubset: true,
      derivedFromDecisions: true,
    });
    expect(payload.adaptive).toBeNull();
    expect(payload.not_recomputed).toEqual([
      "latency p99 bootstrap confidence intervals",
      "audit completeness",
      "revocation metrics",
      "adaptive attack curves",
    ]);
    const systems = payload.systems as Array<Record<string, unknown>>;
    for (const system of systems) {
      expect(system.audit).toBeNull();
      expect(system.revocation).toBeNull();
    }
    const leaderboard = (payload.derived as Record<string, unknown>).leaderboard as Array<
      Record<string, unknown>
    >;
    for (const row of leaderboard) {
      expect(row.auditAvailable).toBe(false);
      expect(row.auditRatio).toBeNull();
      expect(row.auditComplete).toBe(false);
    }
    const vdap = systems.find((system) => system.system === "vdap")!;
    const detection = vdap.detection_all as Record<string, unknown>;
    expect(detection.rate).toBe(1);
    expect((vdap.latency_by_depth as Array<Record<string, unknown>>)[0]?.p99_ci_low_ns).toBeNull();
  });
});

describe("LaTeX export", () => {
  const summary = makeSummary();

  it("emits provenance comments, reimplementation footnote and percentage values", () => {
    const latex = buildLatexTable(summary, [1, 2]);
    expect(latex).toContain("% DelegBench results table — run run-2026-001");
    expect(latex).toContain("% seeds: 1, 2 (all run seeds: 1, 2)");
    expect(latex).toContain("% n_decisions: 15");
    expect(latex).toContain("% simulated: true");
    expect(latex).toContain("% seed_scope: all_seeds");
    expect(latex).toContain("vdap & 80.0\\%");
    expect(latex).toContain("rfc8693$^\\dagger$");
    expect(latex).toContain("Reimplementation (not the original implementation).");
    const vdapLine = latex.split("\n").find((entry) => entry.startsWith("vdap &"))!;
    expect(vdapLine.endsWith("& 100.0% \\\\")).toBe(true);
    const rfcLine = latex.split("\n").find((entry) => entry.startsWith("rfc8693$"))!;
    expect(rfcLine.endsWith("& 80.0% \\\\")).toBe(true);
  });

  it("marks audit as N/A and documents the derived seed scope", () => {
    const derived = deriveSummaryForSeeds(summary, DECISIONS, [1]);
    const latex = buildLatexTable(derived, [1], { derivedFromDecisions: true });
    expect(latex).toContain("% seed_scope: subset_decisions_derived");
    expect(latex).toContain("recomputed in the browser");
    for (const line of latex.split("\n").filter((entry) => entry.startsWith("vdap &") || entry.startsWith("rfc8693"))) {
      expect(line.endsWith("& N/A \\\\")).toBe(true);
    }
    const vdapLine = latex.split("\n").find((entry) => entry.startsWith("vdap &"))!;
    expect(vdapLine).toContain("100.0\\%");
    expect(vdapLine).toContain("50.0\\%");
  });
});

describe("export filenames", () => {
  it("sanitizes run ids", () => {
    const summary = makeSummary({ run_id: "run 2026/001" });
    expect(buildExportFilename(summary, "csv")).toBe("delegbench-run_2026_001.csv");
  });
});
