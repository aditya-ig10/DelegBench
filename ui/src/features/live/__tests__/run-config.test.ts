import { describe, expect, it } from "vitest";

import {
  DEFAULT_ADAPTIVE_BUDGETS,
  applyPreset,
  compareConfigFor,
  compatibleCompareRuns,
  defaultFormDraft,
  describeConfigSummary,
  formDraftFromConfig,
  isCompatibleCompareRun,
  parseBudgetsInput,
  parsedToRunConfig,
  validateFormDraft,
} from "../run-config";
import type { RunConfig, RunInfo } from "../types";

function baseConfig(overrides: Partial<RunConfig> = {}): RunConfig {
  return {
    systems: ["vdap"],
    suites: ["ed25519"],
    workload_preset: "quick",
    depth: 2,
    fan_out: 2,
    seed: 0,
    n_seeds: 1,
    narrowing_strategy: "uniform",
    attack_toggles: {
      mode: "none",
      selected: [],
      include_adaptive: false,
      adaptive_budgets: [],
      include_post_freeze: false,
    },
    ...overrides,
  };
}

function runInfo(runId: string, config: RunConfig): RunInfo {
  return {
    run_id: runId,
    config,
    created_at: "2026-01-01T00:00:00Z",
    demo_seed: false,
    progress: 1,
    simulated: true,
    status: "completed",
  };
}

describe("parseBudgetsInput", () => {
  it("accepts comma or whitespace separated positive integers", () => {
    expect(parseBudgetsInput("10, 100, 1000")).toEqual([10, 100, 1000]);
    expect(parseBudgetsInput("10 100\n1000")).toEqual([10, 100, 1000]);
    expect(parseBudgetsInput("5")).toEqual([5]);
  });

  it("rejects empty, zero, negative, fractional or textual budgets", () => {
    expect(parseBudgetsInput("")).toBeNull();
    expect(parseBudgetsInput(" , ")).toBeNull();
    expect(parseBudgetsInput("0")).toBeNull();
    expect(parseBudgetsInput("-10")).toBeNull();
    expect(parseBudgetsInput("1.5")).toBeNull();
    expect(parseBudgetsInput("10, abc")).toBeNull();
  });
});

describe("defaultFormDraft", () => {
  it("prefers vdap and ed25519 when available", () => {
    const draft = defaultFormDraft({
      systems: ["rfc8693", "vdap"],
      suites: ["mldsa65", "ed25519"],
    });
    expect(draft).toMatchObject({
      systems: ["vdap"],
      suites: ["ed25519"],
      workloadPreset: "quick",
      depth: "2",
      fanOut: "2",
      seed: "0",
      nSeeds: "1",
      narrowingStrategy: "uniform",
      attackMode: "none",
      selectedAttacks: [],
      includeAdaptive: false,
      includePostFreeze: false,
    });
    expect(draft.budgetInput).toBe(DEFAULT_ADAPTIVE_BUDGETS.join(", "));
  });

  it("falls back to the first catalog entry and to empty selections", () => {
    const draft = defaultFormDraft({ systems: ["macaroon"], suites: ["slhdsa-sha2-128s"] });
    expect(draft.systems).toEqual(["macaroon"]);
    expect(draft.suites).toEqual(["slhdsa-sha2-128s"]);
    const empty = defaultFormDraft();
    expect(empty.systems).toEqual([]);
    expect(empty.suites).toEqual([]);
  });
});

describe("applyPreset", () => {
  it("fills preset depth/fan-out for named presets and leaves custom untouched", () => {
    const draft = defaultFormDraft();
    const standard = applyPreset(draft, "standard");
    expect(standard).toMatchObject({ workloadPreset: "standard", depth: "4", fanOut: "3" });
    const full = applyPreset(standard, "full");
    expect(full).toMatchObject({ workloadPreset: "full", depth: "8", fanOut: "10" });
    const custom = applyPreset({ ...full, depth: "6", fanOut: "4" }, "custom");
    expect(custom).toMatchObject({ workloadPreset: "custom", depth: "6", fanOut: "4" });
  });
});

describe("validateFormDraft", () => {
  const catalogDraft = () => defaultFormDraft({ systems: ["vdap"], suites: ["ed25519"] });

  it("produces a valid RunConfig from the default draft", () => {
    const draft = catalogDraft();
    const result = validateFormDraft(draft);
    expect(result.ok).toBe(true);
    if (!result.ok) {
      return;
    }
    expect(result.config).toEqual({
      systems: ["vdap"],
      suites: ["ed25519"],
      workload_preset: "quick",
      depth: 2,
      fan_out: 2,
      seed: 0,
      n_seeds: 1,
      narrowing_strategy: "uniform",
      attack_toggles: {
        mode: "none",
        selected: [],
        include_adaptive: false,
        adaptive_budgets: [],
        include_post_freeze: false,
      },
    });
  });

  it("reports required system and suite selections", () => {
    const result = validateFormDraft({ ...catalogDraft(), systems: [], suites: [] });
    expect(result.ok).toBe(false);
    if (result.ok) {
      return;
    }
    expect(result.errors.systems).toMatch(/at least one protocol system/i);
    expect(result.errors.suites).toMatch(/at least one PQC suite/i);
  });

  it.each([
    ["depth", "0"],
    ["depth", "17"],
    ["depth", "abc"],
    ["depth", ""],
    ["fanOut", "0"],
    ["fanOut", "11"],
    ["seed", "-1"],
    ["seed", "99999999999"],
    ["nSeeds", "0"],
    ["nSeeds", "21"],
  ])("rejects invalid numeric field %s=%s", (field, value) => {
    const result = validateFormDraft({ ...catalogDraft(), [field]: value });
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.errors[field]).toBeTruthy();
    }
  });

  it("requires selected attacks when mode is selected", () => {
    const result = validateFormDraft({
      ...catalogDraft(),
      attackMode: "selected",
      selectedAttacks: [],
    });
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.errors.selectedAttacks).toMatch(/at least one attack/i);
    }
    const valid = validateFormDraft({
      ...catalogDraft(),
      attackMode: "selected",
      selectedAttacks: ["replay", "scope_widening"],
    });
    expect(valid.ok).toBe(true);
    if (valid.ok) {
      expect(valid.config.attack_toggles).toMatchObject({
        mode: "selected",
        selected: ["replay", "scope_widening"],
      });
    }
  });

  it("validates adaptive budgets only when adaptive attacks are enabled", () => {
    const invalid = validateFormDraft({
      ...catalogDraft(),
      includeAdaptive: true,
      budgetInput: "10, nope",
    });
    expect(invalid.ok).toBe(false);
    if (!invalid.ok) {
      expect(invalid.errors.budgetInput).toMatch(/budgets/i);
    }
    const ignored = validateFormDraft({
      ...catalogDraft(),
      includeAdaptive: false,
      budgetInput: "not a budget",
    });
    expect(ignored.ok).toBe(true);
    const valid = validateFormDraft({
      ...catalogDraft(),
      includeAdaptive: true,
      includePostFreeze: true,
      budgetInput: "10, 100 1000",
    });
    expect(valid.ok).toBe(true);
    if (valid.ok) {
      expect(valid.config.attack_toggles).toEqual({
        mode: "none",
        selected: [],
        include_adaptive: true,
        adaptive_budgets: [10, 100, 1000],
        include_post_freeze: true,
      });
    }
  });

  it("round-trips a config through formDraftFromConfig", () => {
    const config = baseConfig({
      systems: ["vdap", "rfc8693"],
      suites: ["ed25519", "mldsa65"],
      workload_preset: "custom",
      depth: 5,
      fan_out: 4,
      seed: 7,
      n_seeds: 2,
      narrowing_strategy: "skewed",
      attack_toggles: {
        mode: "selected",
        selected: ["replay"],
        include_adaptive: true,
        adaptive_budgets: [25, 250],
        include_post_freeze: true,
      },
    });
    const draft = formDraftFromConfig(config);
    expect(draft).toMatchObject({
      systems: ["vdap", "rfc8693"],
      suites: ["ed25519", "mldsa65"],
      workloadPreset: "custom",
      depth: "5",
      fanOut: "4",
      seed: "7",
      nSeeds: "2",
      attackMode: "selected",
      selectedAttacks: ["replay"],
      includeAdaptive: true,
      includePostFreeze: true,
      budgetInput: "25, 250",
    });
    const result = validateFormDraft(draft);
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.config).toEqual(config);
    }
  });

  it("builds a run config directly from parsed values", () => {
    const result = validateFormDraft({
      ...catalogDraft(),
      attackMode: "all",
      selectedAttacks: ["replay"],
    });
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(parsedToRunConfig(result.values).attack_toggles?.selected).toEqual([]);
    }
  });
});

describe("compare helpers", () => {
  const primary = runInfo("run-primary", baseConfig({ systems: ["vdap", "rfc8693"] }));

  it("mirrors primary config with the chosen comparison system", () => {
    const config = compareConfigFor(
      baseConfig({
        systems: ["vdap"],
        suites: ["mldsa65"],
        seed: 7,
        n_seeds: 2,
        depth: 3,
        fan_out: 4,
        attack_toggles: {
          mode: "selected",
          selected: ["replay"],
          include_adaptive: true,
          adaptive_budgets: [10, 100],
          include_post_freeze: false,
        },
      }),
      "macaroon",
    );
    expect(config).toEqual({
      systems: ["macaroon"],
      suites: ["mldsa65"],
      workload_preset: "quick",
      depth: 3,
      fan_out: 4,
      seed: 7,
      n_seeds: 2,
      narrowing_strategy: "uniform",
      attack_toggles: {
        mode: "selected",
        selected: ["replay"],
        include_adaptive: true,
        adaptive_budgets: [10, 100],
        include_post_freeze: false,
      },
    });
  });

  it("identifies compatible single-system comparison runs", () => {
    const compatible = runInfo("run-mac", baseConfig({ systems: ["macaroon"] }));
    const sameSystem = runInfo("run-vdap-single", baseConfig({ systems: ["vdap"] }));
    const wrongDepth = runInfo("run-depth", baseConfig({ systems: ["biscuit"], depth: 4 }));
    const multiSystem = runInfo("run-multi", baseConfig({ systems: ["biscuit", "a1"] }));
    const itself = runInfo("run-primary", baseConfig({ systems: ["biscuit"] }));
    const wrongAttacks = runInfo(
      "run-attacks",
      baseConfig({
        systems: ["biscuit"],
        attack_toggles: {
          mode: "selected",
          selected: ["replay"],
          include_adaptive: false,
          adaptive_budgets: [],
          include_post_freeze: false,
        },
      }),
    );
    expect(isCompatibleCompareRun(primary, compatible)).toBe(true);
    expect(isCompatibleCompareRun(primary, sameSystem)).toBe(false);
    expect(isCompatibleCompareRun(primary, wrongDepth)).toBe(false);
    expect(isCompatibleCompareRun(primary, multiSystem)).toBe(false);
    expect(isCompatibleCompareRun(primary, itself)).toBe(false);
    expect(isCompatibleCompareRun(primary, wrongAttacks)).toBe(false);
    expect(
      compatibleCompareRuns(primary, [primary, compatible, wrongDepth, sameSystem]).map(
        (run) => run.run_id,
      ),
    ).toEqual(["run-mac"]);
    expect(compatibleCompareRuns(null, [compatible])).toEqual([]);
  });

  it("summarises a config for headers", () => {
    const summary = describeConfigSummary(
      baseConfig({
        systems: ["vdap", "rfc8693"],
        attack_toggles: {
          mode: "selected",
          selected: ["replay", "replay2"],
          include_adaptive: false,
          adaptive_budgets: [],
          include_post_freeze: false,
        },
      }),
    );
    expect(summary).toContain("vdap vs rfc8693");
    expect(summary).toContain("ed25519");
    expect(summary).toContain("quick (depth 2, fan-out 2)");
    expect(summary).toContain("seed 0 ×1");
    expect(summary).toContain("attacks 2 selected");
  });
});
