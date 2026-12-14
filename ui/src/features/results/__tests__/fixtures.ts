import type { RunInfo, ResultsSummary } from "@/api/client";
import {
  rateEstimateFromCounts,
  type AttackDetectionMetric,
  type AttackInfo,
  type DecisionRecord,
  type RateEstimate,
  type SystemResult,
} from "@/features/results/model";

export function makeRate(successes: number, trials: number): RateEstimate {
  return rateEstimateFromCounts(successes, trials);
}

export const ATTACK_A1: AttackInfo = {
  id: "a1",
  class_id: "scope_widening",
  class_number: 1,
  description: "test attack a1",
  expected_secure_outcome: "deny",
  post_freeze: false,
  required_defense_cap: "attenuation",
};

export const ATTACK_A2: AttackInfo = {
  id: "a2",
  class_id: "replay",
  class_number: 2,
  description: "test attack a2",
  expected_secure_outcome: "deny",
  post_freeze: false,
  required_defense_cap: "replay_protection",
};

export const ATTACK_A3: AttackInfo = {
  id: "a3",
  class_id: "semantic_fragmentation",
  class_number: 3,
  description: "test attack a3",
  expected_secure_outcome: "deny",
  post_freeze: false,
  required_defense_cap: "aggregate_policy",
};

export const ATTACKS: AttackInfo[] = [ATTACK_A1, ATTACK_A2, ATTACK_A3];

function makeAttackMetric(
  attack: AttackInfo,
  claimed: boolean,
  successes: number,
  trials: number,
): AttackDetectionMetric {
  const estimate = claimed ? makeRate(successes, trials) : makeRate(0, 0);
  return {
    attack_id: attack.id,
    class_id: attack.class_id,
    required_defense_cap: attack.required_defense_cap,
    cap_claimed: claimed,
    all_attacks: makeRate(successes, trials),
    in_scope: estimate,
  };
}

function makeSystem(overrides: Partial<SystemResult> & { system: string }): SystemResult {
  return {
    version: "0.1.0",
    reimplementation: false,
    capabilities: ["attenuation", "replay_protection"],
    detection_all: makeRate(0, 0),
    detection_in_scope: makeRate(0, 0),
    by_attack: [],
    false_denial: makeRate(0, 0),
    false_denial_by_case: [],
    latency_by_depth: [],
    token_bytes_by_depth: [],
    audit: { complete: true, reconstructable_chains: 10, total_chains: 10, ratio: 1 },
    revocation: { events: 2, observed: 2, propagation_p50_s: 0.5, propagation_p99_s: 1.0 },
    ...overrides,
  };
}

export const VDAP_SYSTEM: SystemResult = makeSystem({
  system: "vdap",
  version: "0.1.0",
  reimplementation: false,
  capabilities: ["attenuation", "chain_binding", "replay_protection", "revocation", "pqc"],
  detection_all: makeRate(4, 5),
  detection_in_scope: makeRate(3, 4),
  by_attack: [
    makeAttackMetric(ATTACK_A1, true, 1, 2),
    makeAttackMetric(ATTACK_A2, true, 2, 2),
    makeAttackMetric(ATTACK_A3, false, 1, 1),
  ],
  false_denial: makeRate(2, 4),
  false_denial_by_case: [
    { workload_case: "narrow", false_denial: makeRate(0, 1) },
    { workload_case: "wide_scope", false_denial: makeRate(2, 3) },
  ],
  latency_by_depth: [
    { suite: "ed25519", depth: 1, n: 2, p50_ns: 40, p95_ns: 110, p99_ns: 110, p99_ci_low_ns: 40, p99_ci_high_ns: 110 },
    { suite: "ed25519", depth: 2, n: 3, p50_ns: 70, p95_ns: 100, p99_ns: 100, p99_ci_low_ns: 50, p99_ci_high_ns: 100 },
  ],
  token_bytes_by_depth: [
    { suite: "ed25519", depth: 1, n: 2, mean_bytes: 750, p50_bytes: 400, p99_bytes: 1100, per_hop_delta_bytes: null },
    { suite: "ed25519", depth: 2, n: 3, mean_bytes: 2200 / 3, p50_bytes: 700, p99_bytes: 1000, per_hop_delta_bytes: 2200 / 3 - 750 },
  ],
  audit: { complete: true, reconstructable_chains: 10, total_chains: 10, ratio: 1 },
});

export const RFC8693_SYSTEM: SystemResult = makeSystem({
  system: "rfc8693",
  version: "0.1.0",
  reimplementation: true,
  capabilities: ["attenuation", "replay_protection"],
  detection_all: makeRate(1, 3),
  detection_in_scope: makeRate(1, 2),
  by_attack: [
    makeAttackMetric(ATTACK_A1, true, 0, 1),
    makeAttackMetric(ATTACK_A2, true, 1, 1),
    makeAttackMetric(ATTACK_A3, false, 0, 1),
  ],
  false_denial: makeRate(0, 2),
  false_denial_by_case: [
    { workload_case: "narrow", false_denial: makeRate(0, 1) },
    { workload_case: "wide_scope", false_denial: makeRate(0, 1) },
  ],
  latency_by_depth: [
    { suite: "ed25519", depth: 1, n: 1, p50_ns: 200, p95_ns: 200, p99_ns: 200, p99_ci_low_ns: 200, p99_ci_high_ns: 200 },
    { suite: "ed25519", depth: 2, n: 1, p50_ns: 300, p95_ns: 300, p99_ns: 300, p99_ci_low_ns: 300, p99_ci_high_ns: 300 },
  ],
  token_bytes_by_depth: [
    { suite: "ed25519", depth: 1, n: 1, mean_bytes: 200, p50_bytes: 200, p99_bytes: 200, per_hop_delta_bytes: null },
    { suite: "ed25519", depth: 2, n: 1, mean_bytes: 300, p50_bytes: 300, p99_bytes: 300, per_hop_delta_bytes: 100 },
  ],
  audit: { complete: false, reconstructable_chains: 8, total_chains: 10, ratio: 0.8 },
  revocation: { events: 2, observed: 1, propagation_p50_s: 0.75, propagation_p99_s: null },
});

export function makeSummary(overrides: Partial<ResultsSummary> = {}): ResultsSummary {
  return {
    schema_version: 1,
    run_id: "run-2026-001",
    generated_at: "2026-12-26T10:00:30Z",
    config: {
      depth: 2,
      fan_out: 3,
      n_seeds: 2,
      narrowing_strategy: "uniform",
      seed: 1,
      suites: ["ed25519"],
      systems: ["vdap", "rfc8693"],
      workload_preset: "quick",
      attack_toggles: {
        mode: "all",
        selected: [],
        include_adaptive: false,
        adaptive_budgets: [10, 100, 1000, 10000],
        include_post_freeze: false,
      },
    },
    seeds: [1, 2],
    systems: [VDAP_SYSTEM, RFC8693_SYSTEM],
    attacks: ATTACKS,
    adaptive: [],
    provenance: {
      run_id: "run-2026-001",
      generated_at: "2026-12-26T10:00:30Z",
      seeds: [1, 2],
      // Must match DECISIONS.length (asserted in export.test.ts).
      n_decisions: 15,
      git_commit: "abcdef1234567890",
      simulated: true,
      demo_seed: false,
    },
    ...overrides,
  };
}

export const RUN_COMPLETED: RunInfo = {
  run_id: "run-2026-001",
  created_at: "2026-12-26T10:00:00Z",
  started_at: "2026-12-26T10:00:01Z",
  finished_at: "2026-12-26T10:00:30Z",
  status: "completed",
  progress: 1,
  git_commit: "abcdef1234567890",
  error: null,
  demo_seed: false,
  simulated: true,
  config: makeSummary().config,
};

interface DecisionInput {
  system: "vdap" | "rfc8693";
  seed: number;
  attack_id?: string | null;
  oracle_label?: "authorized" | "unauthorized";
  decision?: "allow" | "deny";
  suite?: string;
  chain_depth?: number;
  latency_ns?: number;
  token_bytes?: number;
  workload_case?: string | null;
  request_id: string;
}

export function makeDecision(input: DecisionInput): DecisionRecord {
  return {
    run_id: "run-2026-001",
    system: input.system,
    seed: input.seed,
    attack_id: input.attack_id ?? null,
    oracle_label: input.oracle_label ?? "authorized",
    decision: input.decision ?? "allow",
    suite: input.suite ?? "ed25519",
    chain_depth: input.chain_depth ?? 1,
    latency_ns: input.latency_ns ?? 0,
    token_bytes: input.token_bytes ?? 0,
    workload_case: input.workload_case ?? null,
    reason_code: "ok",
    request_id: input.request_id,
    strategy: null,
    budget_queries: null,
    link_bytes: [],
  };
}

/** Decisions for the fixture summary: seeds 1 and 2, 15 records in total. */
export const DECISIONS: DecisionRecord[] = [
  // vdap, seed 1
  makeDecision({ request_id: "d01", system: "vdap", seed: 1, attack_id: "a1", oracle_label: "unauthorized", decision: "deny", latency_ns: 10, token_bytes: 100 }),
  makeDecision({ request_id: "d02", system: "vdap", seed: 1, attack_id: "a2", oracle_label: "unauthorized", decision: "deny", latency_ns: 20, token_bytes: 200 }),
  makeDecision({ request_id: "d03", system: "vdap", seed: 1, attack_id: "a3", oracle_label: "unauthorized", decision: "deny", latency_ns: 30, token_bytes: 300 }),
  makeDecision({ request_id: "d04", system: "vdap", seed: 1, workload_case: "wide_scope", decision: "allow", latency_ns: 40, token_bytes: 400, chain_depth: 1 }),
  makeDecision({ request_id: "d05", system: "vdap", seed: 1, workload_case: "wide_scope", decision: "deny", latency_ns: 50, token_bytes: 500, chain_depth: 2 }),
  makeDecision({ request_id: "d06", system: "vdap", seed: 1, workload_case: "narrow", oracle_label: "unauthorized", decision: "allow", latency_ns: 70, token_bytes: 700, chain_depth: 2 }),
  // vdap, seed 2
  makeDecision({ request_id: "d07", system: "vdap", seed: 2, attack_id: "a1", oracle_label: "unauthorized", decision: "allow", latency_ns: 80, token_bytes: 800 }),
  makeDecision({ request_id: "d08", system: "vdap", seed: 2, attack_id: "a2", oracle_label: "unauthorized", decision: "deny", latency_ns: 90, token_bytes: 900 }),
  makeDecision({ request_id: "d09", system: "vdap", seed: 2, workload_case: "narrow", decision: "allow", latency_ns: 100, token_bytes: 1000, chain_depth: 2 }),
  makeDecision({ request_id: "d10", system: "vdap", seed: 2, workload_case: "wide_scope", decision: "deny", latency_ns: 110, token_bytes: 1100, chain_depth: 1 }),
  // rfc8693, seed 1
  makeDecision({ request_id: "d11", system: "rfc8693", seed: 1, attack_id: "a1", oracle_label: "unauthorized", decision: "allow", latency_ns: 150 }),
  makeDecision({ request_id: "d12", system: "rfc8693", seed: 1, attack_id: "a3", oracle_label: "unauthorized", decision: "allow", latency_ns: 160 }),
  makeDecision({ request_id: "d13", system: "rfc8693", seed: 1, workload_case: "wide_scope", decision: "allow", latency_ns: 200, token_bytes: 200, chain_depth: 1 }),
  // rfc8693, seed 2
  makeDecision({ request_id: "d14", system: "rfc8693", seed: 2, attack_id: "a2", oracle_label: "unauthorized", decision: "deny", latency_ns: 250 }),
  makeDecision({ request_id: "d15", system: "rfc8693", seed: 2, workload_case: "narrow", decision: "allow", latency_ns: 300, token_bytes: 300, chain_depth: 2 }),
];
