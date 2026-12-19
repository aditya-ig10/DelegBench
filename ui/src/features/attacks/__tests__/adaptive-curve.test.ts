import { describe, expect, it } from "vitest";

import { deriveAdaptiveCurve } from "../adaptive-curve";
import type { ResultsAdaptiveCurve } from "../types";

const CURVE: ResultsAdaptiveCurve = {
  system: "vdap",
  suite: "ed25519",
  points: [
    {
      queries: 100,
      attempts: 100,
      success: {
        successes: 10,
        trials: 100,
        rate: 0.1,
        ci_low: 0.05,
        ci_high: 0.18,
        ci_method: "wilson",
      },
      strategy_breakdown: [
        {
          strategy: "replay",
          attempts: 50,
          success: { successes: 2, trials: 50, rate: 0.04, ci_low: null, ci_high: null, ci_method: null },
        },
      ],
    },
    {
      queries: 10,
      attempts: 10,
      success: {
        successes: 0,
        trials: 10,
        rate: null,
        ci_low: null,
        ci_high: null,
        ci_method: "none",
      },
      strategy_breakdown: [],
    },
  ],
};

const SUMMARY = {
  adaptive: [
    CURVE,
    {
      system: "vdap",
      suite: "mldsa65",
      points: [
        {
          queries: 10,
          attempts: 10,
          success: { successes: 5, trials: 10, rate: 0.5 },
        },
      ],
    },
    {
      system: "macaroon",
      suite: "ed25519",
      points: [],
    },
  ],
};

describe("deriveAdaptiveCurve", () => {
  it("filters by system and suite, sorts points by budget and derives percentages", () => {
    const derived = deriveAdaptiveCurve(SUMMARY, "vdap", "ed25519");
    expect(derived).not.toBeNull();
    if (!derived) {
      return;
    }
    expect(derived.curve.system).toBe("vdap");
    expect(derived.curve.suite).toBe("ed25519");
    expect(derived.rows.map((row) => row.queries)).toEqual([10, 100]);

    const low = derived.rows[0];
    expect(low.rate).toBeNull();
    expect(low.ratePct).toBeNull();
    expect(low.ciBand).toBeNull();
    expect(low.ciMethod).toBe("none");

    const high = derived.rows[1];
    expect(high.ratePct).toBeCloseTo(10);
    expect(high.ciLowPct).toBeCloseTo(5);
    expect(high.ciHighPct).toBeCloseTo(18);
    expect(high.ciBand).toEqual([5, 18]);
    expect(high.strategies).toEqual([
      {
        strategy: "replay",
        attempts: 50,
        trials: 50,
        successes: 2,
        rate: 0.04,
        ratePct: 4,
      },
    ]);
  });

  it("uses the first suite when the requested suite is absent", () => {
    const derived = deriveAdaptiveCurve(SUMMARY, "vdap", "hybrid-ed25519-mldsa65");
    expect(derived?.curve.suite).toBe("ed25519");
  });

  it("returns null when the system has no adaptive curve", () => {
    expect(deriveAdaptiveCurve(SUMMARY, "biscuit", "ed25519")).toBeNull();
    expect(deriveAdaptiveCurve({ adaptive: null }, "vdap", "ed25519")).toBeNull();
    expect(deriveAdaptiveCurve({}, "vdap", "ed25519")).toBeNull();
  });

  it("returns empty rows for an empty points list", () => {
    const derived = deriveAdaptiveCurve(SUMMARY, "macaroon", "ed25519");
    expect(derived?.rows).toEqual([]);
  });
});
