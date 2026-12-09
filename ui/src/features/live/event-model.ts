import type {
  AlertInfo,
  ApiEvent,
  AttackAttemptInfo,
  DecisionInfo,
  DecisionValue,
  InvokeInfo,
  OracleLabel,
  Outcome,
  RevokeInfo,
  RunConfig,
  RunFinishedInfo,
  RunLens,
  RunStartedInfo,
  RunStatus,
  ScopeSummary,
  SimEvent,
  TokenEventInfo,
} from "./types";

export const TOKEN_EVENT_TYPES: ReadonlySet<string> = new Set(["token_issued", "delegated"]);

export type OutcomeFilter = "all" | "allow" | "deny" | "attack_succeeded" | "false_denial";

function record(value: unknown): Record<string, unknown> | null {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function str(value: unknown, fallback = ""): string {
  return typeof value === "string" ? value : fallback;
}

function nullableStr(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

function num(value: unknown, fallback = 0): number {
  return typeof value === "number" && Number.isFinite(value) ? value : fallback;
}

function nullableNum(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function stringArray(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : [];
}

function numberArray(value: unknown): number[] {
  return Array.isArray(value)
    ? value.filter((item): item is number => typeof item === "number" && Number.isFinite(item))
    : [];
}

function asDecisionValue(value: unknown): DecisionValue {
  return value === "allow" || value === "deny" ? value : "na";
}

function asOracleLabel(value: unknown): OracleLabel {
  return value === "authorized" || value === "unauthorized" ? value : "unknown";
}

function asOutcome(value: unknown): Outcome {
  return value === "TP" || value === "FN" || value === "FP" || value === "TN" ? value : "NA";
}

function normalizeCaveats(value: unknown): Record<string, unknown> {
  const obj = record(value);
  if (obj) {
    return obj;
  }
  if (Array.isArray(value)) {
    const out: Record<string, unknown> = {};
    value.forEach((item, index) => {
      out[typeof item === "string" ? item : String(index)] = typeof item === "string" ? true : item;
    });
    return out;
  }
  return {};
}

export function parseScopeSummary(value: unknown): ScopeSummary | null {
  const obj = record(value);
  if (!obj) {
    return null;
  }
  return {
    resource: str(obj.resource),
    actions: stringArray(obj.actions),
    caveats: normalizeCaveats(obj.caveats),
    expiresAt: nullableNum(obj.expires_at),
    maxDepth: nullableNum(obj.max_depth),
  };
}

function parseToken(payload: Record<string, unknown>): TokenEventInfo | null {
  const nodeId = str(payload.node_id);
  if (!nodeId) {
    return null;
  }
  const depth = Math.trunc(num(payload.depth, num(payload.chain_depth, 0)));
  return {
    system: nullableStr(payload.system),
    suite: nullableStr(payload.suite),
    seed: nullableNum(payload.seed),
    nodeId,
    parentNodeId: nullableStr(payload.parent_node_id),
    depth,
    chainDepth: nullableNum(payload.chain_depth),
    tokenId: nullableStr(payload.token_id),
    tokenBytes: nullableNum(payload.token_bytes),
    scope: parseScopeSummary(payload.scope),
  };
}

function parseInvoke(payload: Record<string, unknown>): InvokeInfo {
  return {
    system: nullableStr(payload.system),
    suite: nullableStr(payload.suite),
    seed: nullableNum(payload.seed),
    requestId: nullableStr(payload.request_id),
    resource: nullableStr(payload.resource),
    action: nullableStr(payload.action),
    workloadCase: nullableStr(payload.workload_case),
  };
}

function parseDecision(payload: Record<string, unknown>): DecisionInfo {
  return {
    system: nullableStr(payload.system),
    suite: nullableStr(payload.suite),
    seed: nullableNum(payload.seed),
    requestId: nullableStr(payload.request_id),
    decision: asDecisionValue(payload.decision),
    reasonCode: str(payload.reason_code, "unknown"),
    oracleLabel: asOracleLabel(payload.oracle_label),
    outcome: asOutcome(payload.outcome),
    attackId: nullableStr(payload.attack_id),
    workloadCase: nullableStr(payload.workload_case),
    chainDepth: nullableNum(payload.chain_depth),
    chainLinkIds: stringArray(payload.chain_link_ids),
    latencyNs: nullableNum(payload.latency_ns),
    tokenBytes: nullableNum(payload.token_bytes),
    budgetQueries: nullableNum(payload.budget_queries),
    strategy: nullableStr(payload.strategy),
  };
}

function parseRevoke(payload: Record<string, unknown>): RevokeInfo {
  return {
    system: nullableStr(payload.system),
    suite: nullableStr(payload.suite),
    seed: nullableNum(payload.seed),
    requestId: nullableStr(payload.request_id),
    requestedIds: stringArray(payload.requested_ids),
    appliedIds: stringArray(payload.applied_ids),
  };
}

function parseAttackAttempt(payload: Record<string, unknown>): AttackAttemptInfo | null {
  const attackId = str(payload.attack_id);
  if (!attackId) {
    return null;
  }
  return {
    system: nullableStr(payload.system),
    suite: nullableStr(payload.suite),
    seed: nullableNum(payload.seed),
    attackId,
    classId: str(payload.class_id, attackId),
    requiredDefenseCap: nullableStr(payload.required_defense_cap),
    requestId: nullableStr(payload.request_id),
    attemptId: nullableStr(payload.attempt_id),
    chainDepth: nullableNum(payload.chain_depth),
    chainLinkIds: stringArray(payload.chain_link_ids),
    tokenBytes: nullableNum(payload.token_bytes),
  };
}

function parseAlert(payload: Record<string, unknown>): AlertInfo {
  return {
    system: nullableStr(payload.system),
    suite: nullableStr(payload.suite),
    seed: nullableNum(payload.seed),
    attackId: nullableStr(payload.attack_id),
    reasonCode: str(payload.reason_code, "alert"),
  };
}

function parseRunStarted(payload: Record<string, unknown>): RunStartedInfo {
  return {
    runId: nullableStr(payload.run_id),
    systems: stringArray(payload.systems),
    suites: stringArray(payload.suites),
    seeds: numberArray(payload.seeds),
  };
}

function parseRunFinished(payload: Record<string, unknown>): RunFinishedInfo {
  return {
    runId: nullableStr(payload.run_id),
    status: nullableStr(payload.status),
    nDecisions: nullableNum(payload.n_decisions),
    nSystems: nullableNum(payload.n_systems),
    nAdaptiveCurves: nullableNum(payload.n_adaptive_curves),
  };
}

/**
 * Convert one raw API event (NDJSON line or SSE frame data) into a SimEvent.
 * Returns null when the record is unusable (no sequence number or no type).
 */
export function parseEvent(raw: unknown, fallbackRunId = ""): SimEvent | null {
  const obj = record(raw);
  if (!obj) {
    return null;
  }
  const seq = nullableNum(obj.seq);
  const type = str(obj.type);
  if (seq === null || !type) {
    return null;
  }
  const payload = record(obj.payload) ?? {};
  const token = TOKEN_EVENT_TYPES.has(type) ? parseToken(payload) : null;
  return {
    runId: str(obj.run_id) || fallbackRunId,
    seq: Math.trunc(seq),
    tSim: num(obj.t_sim, 0),
    tWallNs: num(obj.t_wall_ns, 0),
    type,
    actor: str(obj.actor, "unknown"),
    rawPayload: payload,
    token,
    invoke: type === "invoke" ? parseInvoke(payload) : null,
    decision: type === "decision" ? parseDecision(payload) : null,
    revoke: type === "revoked" ? parseRevoke(payload) : null,
    attackAttempt: type === "attack_attempt" ? parseAttackAttempt(payload) : null,
    alert: type === "alert" ? parseAlert(payload) : null,
    runStarted: type === "run_started" ? parseRunStarted(payload) : null,
    runFinished: type === "run_finished" ? parseRunFinished(payload) : null,
  };
}

export function parseSseEvent(data: string, fallbackRunId = ""): SimEvent | null {
  try {
    return parseEvent(JSON.parse(data) as unknown, fallbackRunId);
  } catch {
    return null;
  }
}

export function parseApiEvent(event: ApiEvent, fallbackRunId = ""): SimEvent | null {
  return parseEvent(event, fallbackRunId);
}

/**
 * Merge events by sequence number, keeping the first copy of every seq and
 * returning an ascending list. Returns the original array reference when
 * nothing new arrived so React state updates can bail out cheaply.
 */
export function mergeEvents(existing: readonly SimEvent[], incoming: readonly SimEvent[]): SimEvent[] {
  if (incoming.length === 0) {
    return existing as SimEvent[];
  }
  const bySeq = new Map<number, SimEvent>();
  for (const event of existing) {
    bySeq.set(event.seq, event);
  }
  let added = false;
  for (const event of incoming) {
    if (!bySeq.has(event.seq)) {
      bySeq.set(event.seq, event);
      added = true;
    }
  }
  if (!added) {
    return existing as SimEvent[];
  }
  return [...bySeq.values()].sort((a, b) => a.seq - b.seq);
}

export function isTerminalStatus(status: RunStatus | null | undefined): boolean {
  return status === "completed" || status === "failed" || status === "cancelled";
}

export function isDenialEvent(event: SimEvent): boolean {
  return event.decision?.decision === "deny";
}

export function isAttackOutcomeEvent(event: SimEvent): boolean {
  return event.decision?.outcome === "FN" || event.alert !== null;
}

export function matchesOutcomeFilter(event: SimEvent, filter: OutcomeFilter): boolean {
  if (filter === "all") {
    return true;
  }
  if (filter === "allow") {
    return event.decision?.decision === "allow";
  }
  if (filter === "deny") {
    return event.decision?.decision === "deny";
  }
  if (filter === "attack_succeeded") {
    return isAttackOutcomeEvent(event);
  }
  return event.decision?.outcome === "FP";
}

export function eventLens(event: SimEvent): RunLens {
  const source =
    event.token ??
    event.decision ??
    event.invoke ??
    event.revoke ??
    event.attackAttempt ??
    event.alert ??
    null;
  if (source) {
    return { system: source.system, suite: source.suite, seed: source.seed };
  }
  if (event.runStarted) {
    return {
      system: event.runStarted.systems[0] ?? null,
      suite: event.runStarted.suites[0] ?? null,
      seed: event.runStarted.seeds[0] ?? null,
    };
  }
  return { system: null, suite: null, seed: null };
}

export function matchesLens(event: SimEvent, lens: RunLens | null): boolean {
  if (!lens) {
    return true;
  }
  if (event.runStarted || event.runFinished) {
    return true;
  }
  const value = eventLens(event);
  if (lens.system !== null && value.system !== null && value.system !== lens.system) {
    return false;
  }
  if (lens.suite !== null && value.suite !== null && value.suite !== lens.suite) {
    return false;
  }
  if (lens.seed !== null && value.seed !== null && value.seed !== lens.seed) {
    return false;
  }
  return true;
}

export function filterEventsByLens(events: readonly SimEvent[], lens: RunLens | null): SimEvent[] {
  if (!lens) {
    return [...events];
  }
  return events.filter((event) => matchesLens(event, lens));
}

export interface LensOptions {
  systems: string[];
  suites: string[];
  seeds: number[];
}

export function lensOptionsFromConfig(config: RunConfig | null | undefined): LensOptions {
  if (!config) {
    return { systems: [], suites: [], seeds: [] };
  }
  const seeds: number[] = [];
  const count = Math.max(1, Math.trunc(config.n_seeds));
  for (let index = 0; index < count; index += 1) {
    seeds.push(config.seed + index);
  }
  return { systems: [...config.systems], suites: [...config.suites], seeds };
}

export interface LensChoice {
  system?: string | null;
  suite?: string | null;
  seed?: number | null;
}

export function effectiveLens(
  config: RunConfig | null | undefined,
  choice: LensChoice | null | undefined,
): RunLens | null {
  if (!config) {
    return null;
  }
  const options = lensOptionsFromConfig(config);
  const system =
    choice?.system && options.systems.includes(choice.system)
      ? choice.system
      : (options.systems[0] ?? null);
  const suite =
    choice?.suite && options.suites.includes(choice.suite) ? choice.suite : (options.suites[0] ?? null);
  const seed =
    choice?.seed !== null &&
    choice?.seed !== undefined &&
    options.seeds.includes(choice.seed)
      ? choice.seed
      : (options.seeds[0] ?? null);
  return { system, suite, seed };
}

const EVENT_TYPE_LABELS: Record<string, string> = {
  run_started: "Run started",
  token_issued: "Token issued",
  delegated: "Delegated",
  invoke: "Invoke",
  decision: "Decision",
  revoked: "Revoked",
  attack_attempt: "Attack attempt",
  alert: "Alert",
  run_finished: "Run finished",
};

export function eventTypeLabel(type: string): string {
  return EVENT_TYPE_LABELS[type] ?? type;
}

export function formatBytes(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) {
    return "—";
  }
  if (Math.abs(value) < 1000) {
    return `${Math.round(value)} B`;
  }
  return `${(value / 1000).toFixed(1)} kB`;
}

export function formatLatency(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) {
    return "—";
  }
  if (value >= 1_000_000) {
    return `${(value / 1_000_000).toFixed(2)} ms`;
  }
  if (value >= 1_000) {
    return `${(value / 1_000).toFixed(1)} µs`;
  }
  return `${Math.round(value)} ns`;
}

export function formatSimTime(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) {
    return "—";
  }
  if (value === 0) {
    return "0 s";
  }
  if (Math.abs(value) >= 100) {
    return `${value.toFixed(1)} s`;
  }
  return `${value.toFixed(3)} s`;
}

/** One-line summary of an event for the event log and accessible list view. */
export function describeEvent(event: SimEvent): string {
  if (event.runStarted) {
    const info = event.runStarted;
    return [
      "Run started",
      `systems ${info.systems.join(", ") || "—"}`,
      `suites ${info.suites.join(", ") || "—"}`,
      `seeds ${info.seeds.join(", ") || "—"}`,
    ].join(" · ");
  }
  if (event.token) {
    const info = event.token;
    if (event.type === "delegated" && info.parentNodeId) {
      return [
        "Delegated",
        `${info.parentNodeId} → ${info.nodeId}`,
        `depth ${info.depth}`,
        info.scope?.resource ?? "scope —",
        formatBytes(info.tokenBytes),
      ].join(" · ");
    }
    return [
      "Token issued",
      info.nodeId,
      `depth ${info.depth}`,
      info.scope?.resource ?? "scope —",
      formatBytes(info.tokenBytes),
    ].join(" · ");
  }
  if (event.invoke) {
    const info = event.invoke;
    return [
      "Invoke",
      `${info.action ?? "?"} ${info.resource ?? "?"}`,
      info.requestId ?? "—",
      info.workloadCase ?? "",
    ]
      .filter(Boolean)
      .join(" · ");
  }
  if (event.decision) {
    const info = event.decision;
    return [
      info.decision === "allow" ? "ALLOW" : info.decision === "deny" ? "DENY" : "N/A",
      info.reasonCode,
      `outcome ${info.outcome}`,
      info.requestId ?? "—",
      info.attackId ? `attack ${info.attackId}` : "",
    ]
      .filter(Boolean)
      .join(" · ");
  }
  if (event.revoke) {
    const info = event.revoke;
    return [
      "Revoked",
      `${info.appliedIds.length} applied / ${info.requestedIds.length} requested`,
      info.requestId ?? "—",
    ].join(" · ");
  }
  if (event.attackAttempt) {
    const info = event.attackAttempt;
    return [
      "Attack attempt",
      info.attackId,
      `class ${info.classId}`,
      info.requestId ?? "—",
    ].join(" · ");
  }
  if (event.alert) {
    const info = event.alert;
    return ["Alert", info.attackId ?? "unknown attack", info.reasonCode].join(" · ");
  }
  if (event.runFinished) {
    const info = event.runFinished;
    return [
      `Run ${info.status ?? "finished"}`,
      `${info.nDecisions ?? "—"} decisions`,
      `${info.nSystems ?? "—"} system(s)`,
      info.nAdaptiveCurves ? `${info.nAdaptiveCurves} adaptive curve(s)` : "",
    ]
      .filter(Boolean)
      .join(" · ");
  }
  return `${eventTypeLabel(event.type)} · ${event.actor}`;
}

export function decisionOutcomeSummary(event: SimEvent): string {
  if (event.decision) {
    return `${event.decision.decision.toUpperCase()} · ${event.decision.reasonCode} · ${event.decision.outcome}`;
  }
  if (event.alert) {
    return `ALERT · ${event.alert.reasonCode} · attack ${event.alert.attackId ?? "unknown"}`;
  }
  if (event.revoke) {
    return `REVOKED · ${event.revoke.appliedIds.join(", ") || "none"}`;
  }
  return describeEvent(event);
}
