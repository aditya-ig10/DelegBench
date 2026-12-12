import type { components } from "@/types/api";

/** API schema aliases used by the live simulation feature. */
export type RunInfo = components["schemas"]["RunInfo"];
export type RunConfig = components["schemas"]["RunConfig"];
export type RunStatus = RunInfo["status"];
export type ApiEvent = components["schemas"]["Event"];

export type DecisionValue = "allow" | "deny" | "na";
export type OracleLabel = "authorized" | "unauthorized" | "unknown";
export type Outcome = "TP" | "FN" | "FP" | "TN" | "NA";
export type NarrowingStrategy = "uniform" | "skewed" | "adversarially_tight";
export type WorkloadPreset = "quick" | "standard" | "full" | "custom";
export type AttackMode = "all" | "selected" | "none";

export interface ScopeSummary {
  resource: string;
  actions: string[];
  caveats: Record<string, unknown>;
  expiresAt: number | null;
  maxDepth: number | null;
}

export interface TokenEventInfo {
  system: string | null;
  suite: string | null;
  seed: number | null;
  nodeId: string;
  parentNodeId: string | null;
  depth: number;
  chainDepth: number | null;
  tokenId: string | null;
  tokenBytes: number | null;
  scope: ScopeSummary | null;
}

export interface InvokeInfo {
  system: string | null;
  suite: string | null;
  seed: number | null;
  requestId: string | null;
  resource: string | null;
  action: string | null;
  workloadCase: string | null;
}

export interface DecisionInfo {
  system: string | null;
  suite: string | null;
  seed: number | null;
  requestId: string | null;
  decision: DecisionValue;
  reasonCode: string;
  oracleLabel: OracleLabel;
  outcome: Outcome;
  attackId: string | null;
  workloadCase: string | null;
  chainDepth: number | null;
  chainLinkIds: string[];
  latencyNs: number | null;
  tokenBytes: number | null;
  budgetQueries: number | null;
  strategy: string | null;
}

export interface RevokeInfo {
  system: string | null;
  suite: string | null;
  seed: number | null;
  requestId: string | null;
  requestedIds: string[];
  appliedIds: string[];
}

export interface AttackAttemptInfo {
  system: string | null;
  suite: string | null;
  seed: number | null;
  attackId: string;
  classId: string;
  requiredDefenseCap: string | null;
  requestId: string | null;
  attemptId: string | null;
  chainDepth: number | null;
  chainLinkIds: string[];
  tokenBytes: number | null;
}

export interface AlertInfo {
  system: string | null;
  suite: string | null;
  seed: number | null;
  attackId: string | null;
  reasonCode: string;
}

export interface RunStartedInfo {
  runId: string | null;
  systems: string[];
  suites: string[];
  seeds: number[];
}

export interface RunFinishedInfo {
  runId: string | null;
  status: string | null;
  nDecisions: number | null;
  nSystems: number | null;
  nAdaptiveCurves: number | null;
}

/**
 * Normalised, defensive view of a simulation event. The API payload is a free-form
 * JSON object; every field is extracted with runtime type guards so a partial or
 * forward-compatible event never crashes the UI.
 */
export interface SimEvent {
  runId: string;
  seq: number;
  tSim: number;
  tWallNs: number;
  type: string;
  actor: string;
  rawPayload: Record<string, unknown>;
  token: TokenEventInfo | null;
  invoke: InvokeInfo | null;
  decision: DecisionInfo | null;
  revoke: RevokeInfo | null;
  attackAttempt: AttackAttemptInfo | null;
  alert: AlertInfo | null;
  runStarted: RunStartedInfo | null;
  runFinished: RunFinishedInfo | null;
}

/** Which slice of a run's events the graph and timeline currently show. */
export interface RunLens {
  system: string | null;
  suite: string | null;
  seed: number | null;
}

export type EntityState = "valid" | "allowed" | "denied" | "revoked" | "attacker";
