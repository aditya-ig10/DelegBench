import { describe, expect, it } from "vitest";

import {
  ATTACK_CLASS_ORDER,
  CAPABILITIES,
  buildCapabilityMatrix,
  buildLeaderboard,
  buildParetoModel,
  buildSecurityScores,
  canUseLogScale,
  ciErrorPair,
  deriveSummaryForSeeds,
  formatRateEstimate,
  isNaRate,
  nearestRankPercentile,
  rateEstimateFromCounts,
  suiteFamily,
  suiteFamilyLabel,
  wilsonInterval,
} from "@/features/results/model";

import {
  DECISIONS,
  VDAP_SYSTEM,
  makeDecision,
  makeRate,
  makeSummary,
} from "./fixtures";

describe("statistics helpers", () => {
  it("computes the Wilson interval matching the harness", () => {
    const interval = wilsonInterval(5, 10);
    expect(interval).not.toBeNull();
    expect(interval!.low).toBeCloseTo(0.236593, 5);
    expect(interval!.high).toBeCloseTo(0.763407, 5);
  });

  it("uses nearest-rank percentiles", () => {
    expect(nearestRankPercentile([], 50)).toBeNull();
    expect(nearestRankPercentile([40, 10, 30, 20], 50)).toBe(20);
    expect(nearestRankPercentile([40, 10, 30, 20], 95)).toBe(40);
    expect(nearestRankPercentile([40, 10, 30, 20], 99)).toBe(40);
    expect(nearestRankPercentile([55, 44, 66], 50)).toBe(55);
    expect(nearestRankPercentile([1, 2, 3], 0)).toBeNull();
  });

  it("represents zero trials as explicit N/A, never 0%", () => {
    const estimate = rateEstimateFromCounts(0, 0);
    expect(estimate).toEqual({
      successes: 0,
      trials: 0,
      rate: null,
      ci_low: null,
      ci_high: null,
      ci_method: "none",
    });
    expect(isNaRate(estimate)).toBe(true);
    expect(formatRateEstimate(estimate)).toBe("N/A");
    expect(ciErrorPair(estimate)).toBeNull();
  });

  it("converts a recorded interval into [minus, plus] error bars clamped at the bounds", () => {
    expect(ciErrorPair(makeRate(5, 10))).toEqual([
      expect.closeTo(0.263407, 5),
      expect.closeTo(0.263407, 5),
    ]);
    const low = ciErrorPair({ successes: 0, trials: 10, rate: 0, ci_low: 0, ci_high: 0.3, ci_method: "wilson" });
    expect(low).toEqual([0, expect.closeTo(0.3, 5)]);
    const high = ciErrorPair({ successes: 10, trials: 10, rate: 1, ci_low: 0.7, ci_high: 1, ci_method: "wilson" });
    expect(high).toEqual([expect.closeTo(0.3, 5), 0]);
  });

  it("only enables log scale when every recorded value is strictly positive", () => {
    expect(canUseLogScale([1, 2, 3])).toBe(true);
    expect(canUseLogScale([1, 0, 3])).toBe(false);
    expect(canUseLogScale([1, -2, 3])).toBe(false);
    expect(canUseLogScale([])).toBe(false);
    expect(canUseLogScale([null, undefined])).toBe(false);
  });
});

describe("deriveSummaryForSeeds", () => {
  const summary = makeSummary();

  it("recomputes detection, false denial and grouped distributions for seed 1", () => {
    const derived = deriveSummaryForSeeds(summary, DECISIONS, [1]);
    expect(derived.seeds).toEqual([1]);
    expect(derived.provenance.seeds).toEqual([1]);
    expect(derived.adaptive).toEqual([]);

    const vdap = derived.systems.find((system) => system.system === "vdap")!;
    expect(vdap.detection_all).toEqual(makeRate(3, 3));
    expect(vdap.detection_in_scope).toEqual(makeRate(2, 2));
    expect(vdap.false_denial).toEqual(makeRate(1, 2));
    // "narrow" only has a benign record labelled unauthorized -> explicit N/A.
    expect(vdap.false_denial_by_case).toEqual([
      { workload_case: "narrow", false_denial: makeRate(0, 0) },
      { workload_case: "wide_scope", false_denial: makeRate(1, 2) },
    ]);

    const byAttack = Object.fromEntries((vdap.by_attack ?? []).map((item) => [item.attack_id, item]));
    expect(byAttack.a1?.all_attacks).toEqual(makeRate(1, 1));
    expect(byAttack.a1?.in_scope).toEqual(makeRate(1, 1));
    expect(byAttack.a2?.all_attacks).toEqual(makeRate(1, 1));
    expect(byAttack.a3?.cap_claimed).toBe(false);
    expect(byAttack.a3?.all_attacks).toEqual(makeRate(1, 1));
    expect(byAttack.a3?.in_scope).toEqual(makeRate(0, 0));
    expect(byAttack.a3?.required_defense_cap).toBe("aggregate_policy");

    expect(vdap.latency_by_depth).toEqual([
      {
        suite: "ed25519",
        depth: 1,
        n: 1,
        p50_ns: 40,
        p95_ns: 40,
        p99_ns: 40,
        p99_ci_low_ns: null,
        p99_ci_high_ns: null,
      },
      {
        suite: "ed25519",
        depth: 2,
        n: 2,
        p50_ns: 50,
        p95_ns: 70,
        p99_ns: 70,
        p99_ci_low_ns: null,
        p99_ci_high_ns: null,
      },
    ]);
    expect(vdap.token_bytes_by_depth).toEqual([
      {
        suite: "ed25519",
        depth: 1,
        n: 1,
        mean_bytes: 400,
        p50_bytes: 400,
        p99_bytes: 400,
        per_hop_delta_bytes: null,
      },
      {
        suite: "ed25519",
        depth: 2,
        n: 2,
        mean_bytes: 600,
        p50_bytes: 500,
        p99_bytes: 700,
        per_hop_delta_bytes: 200,
      },
    ]);

    // Metrics that cannot be recomputed from decisions are explicit sentinels.
    expect(vdap.audit).toEqual({
      complete: false,
      reconstructable_chains: 0,
      total_chains: 0,
      ratio: 0,
    });
    expect(vdap.revocation).toEqual({
      events: 0,
      observed: 0,
      propagation_p50_s: null,
      propagation_p99_s: null,
    });
  });

  it("keeps systems with no decisions in the subset as explicit N/A", () => {
    const derived = deriveSummaryForSeeds(summary, DECISIONS, [1]);
    const rfc = derived.systems.find((system) => system.system === "rfc8693")!;
    expect(rfc.detection_all).toEqual(makeRate(0, 2));
    expect(rfc.detection_in_scope).toEqual(makeRate(0, 1));
    expect(rfc.false_denial).toEqual(makeRate(0, 1));
    const byAttack = Object.fromEntries((rfc.by_attack ?? []).map((item) => [item.attack_id, item]));
    expect(byAttack.a2?.all_attacks).toEqual(makeRate(0, 0));
    expect(byAttack.a2?.in_scope).toEqual(makeRate(0, 0));
    expect(rfc.latency_by_depth).toEqual([
      {
        suite: "ed25519",
        depth: 1,
        n: 1,
        p50_ns: 200,
        p95_ns: 200,
        p99_ns: 200,
        p99_ci_low_ns: null,
        p99_ci_high_ns: null,
      },
    ]);
    expect(rfc.token_bytes_by_depth?.[0]?.per_hop_delta_bytes).toBeNull();

    const empty = deriveSummaryForSeeds(summary, DECISIONS, [99]);
    expect(empty.seeds).toEqual([]);
    expect(empty.provenance.n_decisions).toBe(0);
    for (const system of empty.systems) {
      expect(system.detection_all).toEqual(makeRate(0, 0));
      expect(system.false_denial).toEqual(makeRate(0, 0));
      expect(system.latency_by_depth).toEqual([]);
      expect(system.token_bytes_by_depth).toEqual([]);
      expect(system.false_denial_by_case).toEqual([]);
    }
  });

  it("recomputes seed 2 and the pooled [1, 2] subset independently of summary values", () => {
    const seed2 = deriveSummaryForSeeds(summary, DECISIONS, [2]);
    const vdap2 = seed2.systems.find((system) => system.system === "vdap")!;
    expect(vdap2.detection_all).toEqual(makeRate(1, 2));
    expect(vdap2.detection_in_scope).toEqual(makeRate(1, 2));
    expect(vdap2.false_denial).toEqual(makeRate(1, 2));
    const a3 = vdap2.by_attack?.find((item) => item.attack_id === "a3");
    expect(a3?.all_attacks).toEqual(makeRate(0, 0));

    const both = deriveSummaryForSeeds(summary, DECISIONS, [1, 2]);
    const vdapBoth = both.systems.find((system) => system.system === "vdap")!;
    expect(vdapBoth.detection_all).toEqual(makeRate(4, 5));
    expect(vdapBoth.detection_in_scope).toEqual(makeRate(3, 4));
    expect(vdapBoth.false_denial).toEqual(makeRate(2, 4));
    expect(vdapBoth.false_denial_by_case).toEqual([
      { workload_case: "narrow", false_denial: makeRate(0, 1) },
      { workload_case: "wide_scope", false_denial: makeRate(2, 3) },
    ]);
    expect(vdapBoth.latency_by_depth?.map((entry) => entry.p99_ns)).toEqual([110, 100]);
    expect(vdapBoth.token_bytes_by_depth?.[1]?.per_hop_delta_bytes).toBeCloseTo(2200 / 3 - 750, 10);

    // All-seed derivation (ignoring p99 CIs) reproduces the fixture summary.
    const pooled = deriveSummaryForSeeds(summary, DECISIONS, [1, 2]);
    for (const expected of summary.systems) {
      const actual = pooled.systems.find((system) => system.system === expected.system)!;
      expect(actual.detection_all).toEqual(expected.detection_all);
      expect(actual.detection_in_scope).toEqual(expected.detection_in_scope);
      expect(actual.false_denial).toEqual(expected.false_denial);
      expect(actual.false_denial_by_case).toEqual(expected.false_denial_by_case);
      expect(actual.by_attack).toEqual(expected.by_attack);
      expect(actual.token_bytes_by_depth).toEqual(expected.token_bytes_by_depth);
      expect(actual.latency_by_depth).toEqual(
        (expected.latency_by_depth ?? []).map((entry) => ({
          ...entry,
          p99_ci_low_ns: null,
          p99_ci_high_ns: null,
        })),
      );
    }
  });

  it("orders per-hop token deltas per suite, not across suites", () => {
    const decisions = [
      makeDecision({ request_id: "t1", system: "vdap", seed: 1, suite: "ed25519", chain_depth: 1, latency_ns: 10, token_bytes: 100 }),
      makeDecision({ request_id: "t2", system: "vdap", seed: 1, suite: "ed25519", chain_depth: 2, latency_ns: 10, token_bytes: 250 }),
      makeDecision({ request_id: "t3", system: "vdap", seed: 1, suite: "mldsa65", chain_depth: 1, latency_ns: 10, token_bytes: 1000 }),
      makeDecision({ request_id: "t4", system: "vdap", seed: 1, suite: "mldsa65", chain_depth: 2, latency_ns: 10, token_bytes: 1200 }),
    ];
    const derived = deriveSummaryForSeeds(makeSummary(), decisions, [1]);
    const vdap = derived.systems.find((system) => system.system === "vdap")!;
    expect(
      (vdap.token_bytes_by_depth ?? []).map((entry) => [entry.suite, entry.depth, entry.per_hop_delta_bytes]),
    ).toEqual([
      ["ed25519", 1, null],
      ["ed25519", 2, 150],
      ["mldsa65", 1, null],
      ["mldsa65", 2, 200],
    ]);
  });

  it("does not mutate the source summary", () => {
    const before = JSON.stringify(summary);
    deriveSummaryForSeeds(summary, DECISIONS, [1]);
    expect(JSON.stringify(summary)).toBe(before);
  });
});

describe("capabilities, suites, Pareto and leaderboard semantics", () => {
  const summary = makeSummary();

  it("builds the capability matrix in contract capability order", () => {
    const matrix = buildCapabilityMatrix(summary);
    expect(matrix.capabilities).toEqual([...CAPABILITIES]);
    const vdap = matrix.rows.find((row) => row.system === "vdap")!;
    expect(vdap.claimed.attenuation).toBe(true);
    expect(vdap.claimed.aggregate_policy).toBe(false);
    expect(vdap.claimedCount).toBe(5);
    const rfc = matrix.rows.find((row) => row.system === "rfc8693")!;
    expect(rfc.reimplementation).toBe(true);
    expect(rfc.claimedCount).toBe(2);
  });

  it("classifies suite families", () => {
    expect(suiteFamily("ed25519")).toBe("classical");
    expect(suiteFamily("mldsa65")).toBe("pqc");
    expect(suiteFamily("mlkem768")).toBe("pqc");
    expect(suiteFamily("slhdsa128s")).toBe("pqc");
    expect(suiteFamily("hybrid-ed25519-mldsa65")).toBe("hybrid");
    expect(suiteFamily("unknown-suite")).toBe("unknown");
    expect(suiteFamilyLabel("hybrid-ed25519-mldsa65")).toBe("hybrid classical + PQC");
    expect(suiteFamilyLabel("unknown-suite")).toBe("unclassified suite");
  });

  it("derives security scores only when both rates are finite", () => {
    const scores = buildSecurityScores(summary);
    const vdap = scores.find((item) => item.system === "vdap")!;
    expect(vdap.score).toBeCloseTo(0.5 * 0.75 + 0.5 * (1 - 0.5), 10);
    expect(vdap.reason).toBeNull();

    const withNa = makeSummary({
      systems: [
        {
          ...VDAP_SYSTEM,
          false_denial: makeRate(0, 0),
        },
      ],
    });
    const naScore = buildSecurityScores(withNa)[0]!;
    expect(naScore.score).toBeNull();
    expect(naScore.reason).toBe("false denial is N/A");
  });

  it("excludes systems with N/A inputs from the Pareto model instead of imputing", () => {
    const model = buildParetoModel(makeSummary(), null);
    expect(model.selectedSuite).toBe("ed25519");
    expect(model.depth).toBe(2);
    expect(model.points.map((point) => point.system)).toEqual(["vdap", "rfc8693"]);
    expect(model.missing).toEqual([]);

    const withNa = makeSummary({
      systems: [
        {
          ...VDAP_SYSTEM,
          false_denial: makeRate(0, 0),
        },
        {
          ...makeSummary().systems[1]!,
          latency_by_depth: [],
        },
      ],
    });
    const reduced = buildParetoModel(withNa, null);
    expect(reduced.points).toEqual([]);
    expect(reduced.missing).toEqual([
      { system: "vdap", reason: "false denial is N/A" },
      { system: "rfc8693", reason: "no ed25519 latency at depth 2" },
    ]);
  });

  it("marks audit as unavailable when the leaderboard is derived from a seed subset", () => {
    const apiRows = buildLeaderboard(summary);
    expect(apiRows[0]?.auditAvailable).toBe(true);
    expect(apiRows[0]?.auditRatio).toBe(1);
    expect(apiRows[1]?.auditRatio).toBe(0.8);

    const derivedRows = buildLeaderboard(summary, { auditAvailable: false });
    expect(derivedRows[0]?.auditAvailable).toBe(false);
    expect(derivedRows[0]?.auditRatio).toBeNull();
    expect(derivedRows[0]?.auditComplete).toBe(false);
    expect(derivedRows[1]?.auditRatio).toBeNull();
  });

  it("keeps the attack class order used by the heatmap", () => {
    expect(ATTACK_CLASS_ORDER[0]).toBe("scope_widening");
    expect(new Set(ATTACK_CLASS_ORDER).size).toBe(ATTACK_CLASS_ORDER.length);
  });
});
