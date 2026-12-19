import { z } from "zod";

import type { RunConfig } from "@/api/client";

import type { AttackInfo } from "./types";

/** Suite ids from contracts/registry. Used only as a fallback before /pqc/suites answers. */
export const KNOWN_SUITE_IDS = [
  "ed25519",
  "mldsa44",
  "mldsa65",
  "mldsa87",
  "hybrid-ed25519-mldsa65",
  "slhdsa-sha2-128s",
] as const;

/** UI query-budget presets; the user can always enter a different integer >= 1. */
export const BUDGET_PRESETS = [10, 100, 1000, 10000] as const;
export const DEFAULT_BUDGET = 100;
export const DECISIONS_PAGE_SIZE = 500;
export const ATTACK_POLL_INTERVAL_MS = 400;

export type AttackSelectionMode = "selected" | "all" | "adaptive";
export type AttackSelectionKind = "class" | "attacks";

export interface AttackLabDraft {
  system: string;
  suite: string;
  selectionMode: AttackSelectionMode;
  selectionKind: AttackSelectionKind;
  selectedClasses: string[];
  selectedAttacks: string[];
  includeAdaptive: boolean;
  /** Raw budget input; validated with parseBudgetInput before launch. */
  budgetInput: string;
  seed?: number;
}

export interface AttackCatalog {
  classIds: string[];
  attacks: AttackInfo[];
  /** Optional protocol names from GET /protocols for system validation. */
  systems?: string[];
}

export interface AttackClassGroup {
  classId: string;
  attacks: AttackInfo[];
}

const runConfigSchema = z.object({
  systems: z.array(z.string().min(1)).min(1),
  suites: z.array(z.string().min(1)).min(1),
  workload_preset: z.enum(["quick", "standard", "full", "custom"]),
  depth: z.number().int().min(1).max(16),
  fan_out: z.number().int().min(1).max(10),
  seed: z.number().int().min(0).max(2 ** 31 - 1),
  n_seeds: z.number().int().min(1),
  narrowing_strategy: z.enum(["uniform", "skewed", "adversarially_tight"]),
  attack_toggles: z.object({
    mode: z.enum(["all", "selected", "none"]),
    selected: z.array(z.string()),
    include_adaptive: z.boolean(),
    adaptive_budgets: z.array(z.number().int().min(1)),
    include_post_freeze: z.boolean(),
  }),
});

export function frozenAttacks(attacks: readonly AttackInfo[]): AttackInfo[] {
  return attacks.filter((attack) => !attack.post_freeze);
}

export function groupAttacksByClass(
  classIds: readonly string[],
  attacks: readonly AttackInfo[],
): AttackClassGroup[] {
  const groups: AttackClassGroup[] = [];
  const seen = new Set<string>();
  const addGroup = (classId: string) => {
    if (seen.has(classId)) {
      return;
    }
    const members = attacks.filter((attack) => attack.class_id === classId && !attack.post_freeze);
    if (members.length === 0) {
      return;
    }
    seen.add(classId);
    groups.push({ classId, attacks: members });
  };
  for (const classId of classIds) {
    addGroup(classId);
  }
  // Defensive: include a class that appeared in attacks but not in class_ids.
  for (const attack of attacks) {
    addGroup(attack.class_id);
  }
  return groups;
}

export function parseBudgetInput(raw: string): number | null {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    return null;
  }
  const value = Number(trimmed);
  if (!Number.isSafeInteger(value) || value < 1) {
    return null;
  }
  return value;
}

/** Index of the nearest preset for the given budget input (used to position the slider). */
export function budgetPresetIndex(budgetInput: string): number {
  const value = parseBudgetInput(budgetInput);
  if (value === null) {
    return 0;
  }
  let bestIndex = 0;
  let bestDistance = Number.POSITIVE_INFINITY;
  BUDGET_PRESETS.forEach((preset, index) => {
    const distance = Math.abs(preset - value);
    if (distance < bestDistance) {
      bestDistance = distance;
      bestIndex = index;
    }
  });
  return bestIndex;
}

export function budgetFromPresetIndex(index: number): number {
  const clamped = Number.isFinite(index)
    ? Math.min(BUDGET_PRESETS.length - 1, Math.max(0, Math.round(index)))
    : 0;
  return BUDGET_PRESETS[clamped];
}

export function normalizeSelection(values: readonly string[]): string[] {
  const clean: string[] = [];
  const seen = new Set<string>();
  for (const value of values) {
    const trimmed = value.trim();
    if (trimmed.length === 0 || seen.has(trimmed)) {
      continue;
    }
    seen.add(trimmed);
    clean.push(trimmed);
  }
  return clean;
}

function selectedItems(draft: AttackLabDraft): string[] {
  if (draft.selectionMode !== "selected") {
    return [];
  }
  const source =
    draft.selectionKind === "class" ? draft.selectedClasses : draft.selectedAttacks;
  return normalizeSelection(source);
}

export function validateAttackDraft(draft: AttackLabDraft, catalog?: AttackCatalog): string[] {
  const errors: string[] = [];
  const system = draft.system.trim();
  if (system.length === 0) {
    errors.push("Choose a target system.");
  } else if (catalog?.systems && !catalog.systems.includes(system)) {
    errors.push(`Unknown target system ${system}.`);
  }
  if (draft.suite.trim().length === 0) {
    errors.push("Choose a crypto suite.");
  }
  if (parseBudgetInput(draft.budgetInput) === null) {
    errors.push("Budget must be a whole number of queries ≥ 1.");
  }
  if (draft.seed !== undefined) {
    if (!Number.isInteger(draft.seed) || draft.seed < 0 || draft.seed > 2 ** 31 - 1) {
      errors.push("Seed must be an integer between 0 and 2147483647.");
    }
  }
  if (draft.selectionMode === "selected") {
    const selected = selectedItems(draft);
    if (selected.length === 0) {
      errors.push(
        draft.selectionKind === "class"
          ? "Select at least one attack class."
          : "Select at least one concrete attack.",
      );
    } else if (catalog) {
      const frozen = frozenAttacks(catalog.attacks);
      const frozenIds = new Set(frozen.map((attack) => attack.id));
      const postFreezeIds = new Set(
        catalog.attacks.filter((attack) => attack.post_freeze).map((attack) => attack.id),
      );
      const classIds = new Set(catalog.classIds);
      const frozenClassIds = new Set<string>(frozen.map((attack) => attack.class_id));
      for (const item of selected) {
        if (postFreezeIds.has(item)) {
          errors.push(`Post-freeze attack ${item} is excluded (include_post_freeze=false).`);
        } else if (draft.selectionKind === "attacks") {
          if (!frozenIds.has(item)) {
            errors.push(`Unknown attack id ${item}.`);
          }
        } else if (!classIds.has(item)) {
          errors.push(`Unknown attack class ${item}.`);
        } else if (!frozenClassIds.has(item)) {
          errors.push(`Attack class ${item} has no frozen attacks.`);
        }
      }
    }
  }
  return errors;
}

/**
 * Construct the exact POST /runs payload for the Attack Lab draft.
 *
 * The lab intentionally fixes workload/depth/seed defaults so an attack run is
 * fast and reproducible. Re-running an existing run re-posts its stored config
 * (including that run's own seed) rather than calling this builder.
 */
export function buildAttackRunConfig(draft: AttackLabDraft): RunConfig {
  const errors = validateAttackDraft(draft);
  if (errors.length > 0) {
    throw new Error(errors.join(" "));
  }
  const adaptiveOnly = draft.selectionMode === "adaptive";
  const selected = adaptiveOnly ? [] : selectedItems(draft);
  const budget = parseBudgetInput(draft.budgetInput);
  if (budget === null) {
    throw new Error("Budget must be a whole number of queries ≥ 1.");
  }
  const candidate = {
    systems: [draft.system.trim()],
    suites: [draft.suite.trim()],
    workload_preset: "quick",
    depth: 4,
    fan_out: 3,
    seed: Math.trunc(draft.seed ?? 0),
    n_seeds: 1,
    narrowing_strategy: "uniform",
    attack_toggles: {
      mode: adaptiveOnly ? "none" : draft.selectionMode,
      selected,
      include_adaptive: adaptiveOnly ? true : draft.includeAdaptive,
      adaptive_budgets: [budget],
      include_post_freeze: false,
    },
  };
  const parsed = runConfigSchema.safeParse(candidate);
  if (!parsed.success) {
    const detail = parsed.error.issues
      .map((issue) => `${issue.path.join(".")}: ${issue.message}`)
      .join("; ");
    throw new Error(`Invalid run config: ${detail}`);
  }
  return parsed.data;
}
