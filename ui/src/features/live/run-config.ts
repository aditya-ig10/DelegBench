import { z } from "zod";

import type { AttackMode, NarrowingStrategy, RunConfig, RunInfo, WorkloadPreset } from "./types";

export const WORKLOAD_PRESETS: readonly WorkloadPreset[] = ["quick", "standard", "full", "custom"];
export const NARROWING_STRATEGIES: readonly NarrowingStrategy[] = [
  "uniform",
  "skewed",
  "adversarially_tight",
];
export const ATTACK_MODES: readonly AttackMode[] = ["none", "selected", "all"];
export const DEFAULT_ADAPTIVE_BUDGETS: readonly number[] = [10, 100, 1000, 10000];

/** Depth/fan-out defaults that mirror the harness workload presets (form values only). */
export const PRESET_DEFAULTS: Record<WorkloadPreset, { depth: number; fanOut: number }> = {
  quick: { depth: 2, fanOut: 2 },
  standard: { depth: 4, fanOut: 3 },
  full: { depth: 8, fanOut: 10 },
  custom: { depth: 4, fanOut: 3 },
};

export const DEPTH_MIN = 1;
export const DEPTH_MAX = 16;
export const FAN_OUT_MIN = 1;
export const FAN_OUT_MAX = 10;
export const SEED_MAX = 2 ** 31 - 1;
export const N_SEEDS_MAX = 20;

function wholeNumberField(label: string, min: number, max: number) {
  return z
    .string()
    .trim()
    .min(1, `${label} is required.`)
    .regex(/^\d+$/, `${label} must be a whole number.`)
    .transform((value) => Number(value))
    .pipe(
      z
        .number()
        .int()
        .min(min, `${label} must be between ${min} and ${max}.`)
        .max(max, `${label} must be between ${min} and ${max}.`),
    );
}

export const liveRunFormSchema = z
  .object({
    systems: z.array(z.string().min(1)).min(1, "Select at least one protocol system."),
    suites: z.array(z.string().min(1)).min(1, "Select at least one PQC suite."),
    workloadPreset: z.enum(["quick", "standard", "full", "custom"]),
    depth: wholeNumberField("Depth", DEPTH_MIN, DEPTH_MAX),
    fanOut: wholeNumberField("Fan-out", FAN_OUT_MIN, FAN_OUT_MAX),
    seed: wholeNumberField("Seed", 0, SEED_MAX),
    nSeeds: wholeNumberField("Seeds per system", 1, N_SEEDS_MAX),
    narrowingStrategy: z.enum(["uniform", "skewed", "adversarially_tight"]),
    attackMode: z.enum(["none", "selected", "all"]),
    selectedAttacks: z.array(z.string().min(1)),
    includeAdaptive: z.boolean(),
    includePostFreeze: z.boolean(),
    budgetInput: z.string(),
  })
  .superRefine((values, ctx) => {
    if (values.attackMode === "selected" && values.selectedAttacks.length === 0) {
      ctx.addIssue({
        code: "custom",
        path: ["selectedAttacks"],
        message: "Select at least one attack class, or switch attacks off.",
      });
    }
    if (values.includeAdaptive && parseBudgetsInput(values.budgetInput) === null) {
      ctx.addIssue({
        code: "custom",
        path: ["budgetInput"],
        message: "Enter positive whole-number budgets separated by commas, e.g. 10, 100, 1000.",
      });
    }
  });

export type LiveRunFormDraft = z.input<typeof liveRunFormSchema>;
export type LiveRunFormParsed = z.output<typeof liveRunFormSchema>;

export function parseBudgetsInput(raw: string): number[] | null {
  const parts = raw
    .split(/[\s,]+/)
    .map((part) => part.trim())
    .filter(Boolean);
  if (parts.length === 0) {
    return null;
  }
  const budgets: number[] = [];
  for (const part of parts) {
    if (!/^\d+$/.test(part)) {
      return null;
    }
    const value = Number(part);
    if (!Number.isSafeInteger(value) || value < 1) {
      return null;
    }
    budgets.push(value);
  }
  return budgets;
}

export interface CatalogChoices {
  systems?: readonly string[];
  suites?: readonly string[];
}

export function defaultFormDraft(catalog: CatalogChoices = {}): LiveRunFormDraft {
  const systems = catalog.systems ?? [];
  const suites = catalog.suites ?? [];
  const system = systems.includes("vdap") ? "vdap" : (systems[0] ?? "");
  const suite = suites.includes("ed25519") ? "ed25519" : (suites[0] ?? "");
  const defaults = PRESET_DEFAULTS.quick;
  return {
    systems: system ? [system] : [],
    suites: suite ? [suite] : [],
    workloadPreset: "quick",
    depth: String(defaults.depth),
    fanOut: String(defaults.fanOut),
    seed: "0",
    nSeeds: "1",
    narrowingStrategy: "uniform",
    attackMode: "none",
    selectedAttacks: [],
    includeAdaptive: false,
    includePostFreeze: false,
    budgetInput: DEFAULT_ADAPTIVE_BUDGETS.join(", "),
  };
}

export function formDraftFromConfig(config: RunConfig): LiveRunFormDraft {
  const toggles = config.attack_toggles;
  return {
    systems: [...config.systems],
    suites: [...config.suites],
    workloadPreset: config.workload_preset,
    depth: String(config.depth),
    fanOut: String(config.fan_out),
    seed: String(config.seed),
    nSeeds: String(config.n_seeds),
    narrowingStrategy: config.narrowing_strategy,
    attackMode: toggles?.mode ?? "none",
    selectedAttacks: toggles?.mode === "selected" ? [...(toggles.selected ?? [])] : [],
    includeAdaptive: toggles?.include_adaptive ?? false,
    includePostFreeze: toggles?.include_post_freeze ?? false,
    budgetInput:
      toggles?.adaptive_budgets && toggles.adaptive_budgets.length > 0
        ? toggles.adaptive_budgets.join(", ")
        : DEFAULT_ADAPTIVE_BUDGETS.join(", "),
  };
}

export function applyPreset(
  draft: LiveRunFormDraft,
  preset: LiveRunFormDraft["workloadPreset"],
): LiveRunFormDraft {
  if (preset === "custom") {
    return { ...draft, workloadPreset: preset };
  }
  const defaults = PRESET_DEFAULTS[preset];
  return {
    ...draft,
    workloadPreset: preset,
    depth: String(defaults.depth),
    fanOut: String(defaults.fanOut),
  };
}

export function parsedToRunConfig(parsed: LiveRunFormParsed): RunConfig {
  const budgets = parseBudgetsInput(parsed.budgetInput) ?? [...DEFAULT_ADAPTIVE_BUDGETS];
  return {
    systems: [...parsed.systems],
    suites: [...parsed.suites],
    workload_preset: parsed.workloadPreset,
    depth: parsed.depth,
    fan_out: parsed.fanOut,
    seed: parsed.seed,
    n_seeds: parsed.nSeeds,
    narrowing_strategy: parsed.narrowingStrategy,
    attack_toggles: {
      mode: parsed.attackMode,
      selected: parsed.attackMode === "selected" ? [...parsed.selectedAttacks] : [],
      include_adaptive: parsed.includeAdaptive,
      adaptive_budgets: parsed.includeAdaptive ? budgets : [],
      include_post_freeze: parsed.includePostFreeze,
    },
  };
}

export type FormValidationResult =
  | { ok: true; config: RunConfig; values: LiveRunFormParsed }
  | { ok: false; errors: Record<string, string> };

export function validateFormDraft(draft: LiveRunFormDraft): FormValidationResult {
  const result = liveRunFormSchema.safeParse(draft);
  if (!result.success) {
    const errors: Record<string, string> = {};
    for (const issue of result.error.issues) {
      const key = issue.path.join(".") || "form";
      if (!errors[key]) {
        errors[key] = issue.message;
      }
    }
    return { ok: false, errors };
  }
  return { ok: true, config: parsedToRunConfig(result.data), values: result.data };
}

function sameStringSet(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) {
    return false;
  }
  const setB = new Set(b);
  return a.every((item) => setB.has(item));
}

/** A compare run mirrors the primary workload/config but swaps in one system. */
export function compareConfigFor(config: RunConfig, systemB: string): RunConfig {
  const toggles = config.attack_toggles;
  return {
    systems: [systemB],
    suites: [...config.suites],
    workload_preset: config.workload_preset,
    depth: config.depth,
    fan_out: config.fan_out,
    seed: config.seed,
    n_seeds: config.n_seeds,
    narrowing_strategy: config.narrowing_strategy,
    attack_toggles: {
      mode: toggles?.mode ?? "none",
      selected: [...(toggles?.selected ?? [])],
      include_adaptive: toggles?.include_adaptive ?? false,
      adaptive_budgets: [...(toggles?.adaptive_budgets ?? [])],
      include_post_freeze: toggles?.include_post_freeze ?? false,
    },
  };
}

export function isCompatibleCompareRun(primary: RunInfo, candidate: RunInfo): boolean {
  if (primary.run_id === candidate.run_id) {
    return false;
  }
  if (candidate.config.systems.length !== 1) {
    return false;
  }
  const candidateSystem = candidate.config.systems[0];
  if (candidateSystem && primary.config.systems.includes(candidateSystem)) {
    return false;
  }
  const a = primary.config;
  const b = candidate.config;
  if (a.workload_preset !== b.workload_preset) {
    return false;
  }
  if (a.depth !== b.depth || a.fan_out !== b.fan_out || a.seed !== b.seed || a.n_seeds !== b.n_seeds) {
    return false;
  }
  if (a.narrowing_strategy !== b.narrowing_strategy) {
    return false;
  }
  if (!sameStringSet(a.suites, b.suites)) {
    return false;
  }
  const toggleA = a.attack_toggles;
  const toggleB = b.attack_toggles;
  const modeA = toggleA?.mode ?? "none";
  const modeB = toggleB?.mode ?? "none";
  if (modeA !== modeB) {
    return false;
  }
  if (modeA === "selected" && !sameStringSet(toggleA?.selected ?? [], toggleB?.selected ?? [])) {
    return false;
  }
  if ((toggleA?.include_adaptive ?? false) !== (toggleB?.include_adaptive ?? false)) {
    return false;
  }
  if ((toggleA?.include_post_freeze ?? false) !== (toggleB?.include_post_freeze ?? false)) {
    return false;
  }
  return true;
}

export function compatibleCompareRuns(primary: RunInfo | null | undefined, runs: readonly RunInfo[]): RunInfo[] {
  if (!primary) {
    return [];
  }
  return runs.filter((candidate) => isCompatibleCompareRun(primary, candidate));
}

export function describeConfigSummary(config: RunConfig): string {
  const systems = config.systems.join(" vs ") || "—";
  const suites = config.suites.join(", ") || "—";
  const attackMode = config.attack_toggles?.mode ?? "none";
  const attackLabel =
    attackMode === "selected"
      ? `attacks ${config.attack_toggles?.selected?.length ?? 0} selected`
      : `attacks ${attackMode}`;
  return `${systems} · ${suites} · ${config.workload_preset} (depth ${config.depth}, fan-out ${config.fan_out}) · seed ${config.seed} ×${config.n_seeds} · ${attackLabel}`;
}
