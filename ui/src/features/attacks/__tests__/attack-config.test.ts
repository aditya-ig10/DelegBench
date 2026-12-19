import { describe, expect, it } from "vitest";

import {
  BUDGET_PRESETS,
  DEFAULT_BUDGET,
  budgetFromPresetIndex,
  budgetPresetIndex,
  buildAttackRunConfig,
  frozenAttacks,
  groupAttacksByClass,
  normalizeSelection,
  parseBudgetInput,
  validateAttackDraft,
  type AttackLabDraft,
} from "../attack-config";
import type { AttackInfo } from "../types";

function attack(overrides: Partial<AttackInfo> & Pick<AttackInfo, "id" | "class_id">): AttackInfo {
  return {
    applicable_to: ["vdap"],
    class_number: 1,
    description: "fixture",
    expected_secure_outcome: "deny",
    post_freeze: false,
    required_defense_cap: "attenuation",
    ...overrides,
  };
}

const CATALOG = {
  classIds: ["scope_widening", "semantic_fragmentation"],
  attacks: [
    attack({ id: "scope_widening", class_id: "scope_widening" }),
    attack({ id: "signature_swap", class_id: "forged_signature", required_defense_cap: "chain_binding" }),
    attack({
      id: "semantic_split",
      class_id: "semantic_fragmentation",
      class_number: 15,
      required_defense_cap: "aggregate_policy",
    }),
    attack({ id: "post_freeze_probe", class_id: "scope_widening", post_freeze: true }),
  ],
  systems: ["vdap", "macaroon"],
};

const BASE_DRAFT: AttackLabDraft = {
  system: "vdap",
  suite: "ed25519",
  selectionMode: "selected",
  selectionKind: "class",
  selectedClasses: ["scope_widening"],
  selectedAttacks: [],
  includeAdaptive: true,
  budgetInput: String(DEFAULT_BUDGET),
};

describe("budget helpers", () => {
  it("parses whole positive integers only", () => {
    expect(parseBudgetInput("10")).toBe(10);
    expect(parseBudgetInput(" 100 ")).toBe(100);
    expect(parseBudgetInput("0")).toBeNull();
    expect(parseBudgetInput("-5")).toBeNull();
    expect(parseBudgetInput("1.5")).toBeNull();
    expect(parseBudgetInput("abc")).toBeNull();
    expect(parseBudgetInput("")).toBeNull();
  });

  it("maps slider indices to contract presets without extrapolation", () => {
    expect(BUDGET_PRESETS).toEqual([10, 100, 1000, 10000]);
    expect(budgetFromPresetIndex(2)).toBe(1000);
    expect(budgetFromPresetIndex(-3)).toBe(10);
    expect(budgetFromPresetIndex(99)).toBe(10000);
    expect(budgetFromPresetIndex(Number.NaN)).toBe(10);
    expect(budgetPresetIndex("10")).toBe(0);
    expect(budgetPresetIndex("10000")).toBe(3);
    expect(budgetPresetIndex("500")).toBe(1);
    expect(budgetPresetIndex("garbage")).toBe(0);
  });

  it("normalizes selection lists by trimming and de-duplicating", () => {
    expect(normalizeSelection([" a ", "a", "", "b"])).toEqual(["a", "b"]);
  });
});

describe("catalog helpers", () => {
  it("excludes post-freeze attacks and groups by class", () => {
    expect(frozenAttacks(CATALOG.attacks).map((item) => item.id)).toEqual([
      "scope_widening",
      "signature_swap",
      "semantic_split",
    ]);
    const groups = groupAttacksByClass(["scope_widening"], CATALOG.attacks);
    expect(groups.map((group) => [group.classId, group.attacks.length])).toEqual([
      ["scope_widening", 1],
      ["forged_signature", 1],
      ["semantic_fragmentation", 1],
    ]);
  });
});

describe("validateAttackDraft", () => {
  it("accepts a minimal selected-class draft", () => {
    expect(validateAttackDraft(BASE_DRAFT, CATALOG)).toEqual([]);
  });

  it("rejects missing system/suite, invalid budget and unknown system", () => {
    const errors = validateAttackDraft(
      { ...BASE_DRAFT, system: "", suite: "", budgetInput: "0" },
      CATALOG,
    );
    expect(errors).toContain("Choose a target system.");
    expect(errors).toContain("Choose a crypto suite.");
    expect(errors).toContain("Budget must be a whole number of queries ≥ 1.");
    expect(validateAttackDraft({ ...BASE_DRAFT, system: "nope" }, CATALOG)).toContain(
      "Unknown target system nope.",
    );
  });

  it("requires a non-empty selection in selected mode", () => {
    expect(
      validateAttackDraft({ ...BASE_DRAFT, selectedClasses: [] }, CATALOG),
    ).toContain("Select at least one attack class.");
    expect(
      validateAttackDraft(
        { ...BASE_DRAFT, selectionKind: "attacks", selectedAttacks: [] },
        CATALOG,
      ),
    ).toContain("Select at least one concrete attack.");
  });

  it("rejects post-freeze and unknown ids/classes", () => {
    expect(
      validateAttackDraft(
        { ...BASE_DRAFT, selectionKind: "attacks", selectedAttacks: ["post_freeze_probe"] },
        CATALOG,
      ),
    ).toContain("Post-freeze attack post_freeze_probe is excluded (include_post_freeze=false).");
    expect(
      validateAttackDraft(
        { ...BASE_DRAFT, selectionKind: "attacks", selectedAttacks: ["ghost"] },
        CATALOG,
      ),
    ).toContain("Unknown attack id ghost.");
    expect(validateAttackDraft({ ...BASE_DRAFT, selectedClasses: ["ghost"] }, CATALOG)).toContain(
      "Unknown attack class ghost.",
    );
  });

  it("allows adaptive-only mode without any selected attacks", () => {
    const draft: AttackLabDraft = {
      ...BASE_DRAFT,
      selectionMode: "adaptive",
      selectedClasses: [],
      includeAdaptive: false,
    };
    expect(validateAttackDraft(draft, CATALOG)).toEqual([]);
  });
});

describe("buildAttackRunConfig", () => {
  it("builds the fixed quick profile for a selected class", () => {
    const config = buildAttackRunConfig(BASE_DRAFT);
    expect(config).toEqual({
      systems: ["vdap"],
      suites: ["ed25519"],
      workload_preset: "quick",
      depth: 4,
      fan_out: 3,
      seed: 0,
      n_seeds: 1,
      narrowing_strategy: "uniform",
      attack_toggles: {
        mode: "selected",
        selected: ["scope_widening"],
        include_adaptive: true,
        adaptive_budgets: [100],
        include_post_freeze: false,
      },
    });
  });

  it("uses mode none and include_adaptive=true for adaptive-only runs", () => {
    const config = buildAttackRunConfig({
      ...BASE_DRAFT,
      selectionMode: "adaptive",
      selectedClasses: ["scope_widening"],
      includeAdaptive: false,
      budgetInput: "10",
    });
    expect(config.attack_toggles).toEqual({
      mode: "none",
      selected: [],
      include_adaptive: true,
      adaptive_budgets: [10],
      include_post_freeze: false,
    });
  });

  it("supports concrete attack selection and all mode", () => {
    const selected = buildAttackRunConfig({
      ...BASE_DRAFT,
      selectionKind: "attacks",
      selectedClasses: [],
      selectedAttacks: ["scope_widening", "signature_swap"],
      includeAdaptive: false,
    });
    expect(selected.attack_toggles?.selected).toEqual(["scope_widening", "signature_swap"]);
    expect(selected.attack_toggles?.include_adaptive).toBe(false);

    const all = buildAttackRunConfig({ ...BASE_DRAFT, selectionMode: "all" });
    expect(all.attack_toggles?.mode).toBe("all");
    expect(all.attack_toggles?.selected).toEqual([]);
  });

  it("throws on invalid drafts", () => {
    expect(() => buildAttackRunConfig({ ...BASE_DRAFT, budgetInput: "0" })).toThrow(
      /Budget must be a whole number/,
    );
    expect(() => buildAttackRunConfig({ ...BASE_DRAFT, selectedClasses: [] })).toThrow(
      /Select at least one attack class/,
    );
  });
});
