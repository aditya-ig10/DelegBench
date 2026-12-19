import { z } from "zod";

import type { AttackAttempt, AttackReplayResult, DecisionRecord, DecisionValue, OracleLabel, OutcomeCode } from "./types";
import { badgeFromOutcomeCode, decisionValueFromAllow, outcomeCodeFromDecision } from "./decision-outcome";
import { decodeBase64Bytes } from "./token-diff";

const runEventSchema = z.object({
  run_id: z.string(),
  seq: z.number().int().nonnegative(),
  t_sim: z.number(),
  t_wall_ns: z.number().nonnegative(),
  type: z.string(),
  actor: z.string(),
  payload: z.record(z.string(), z.unknown()).default({}),
});

export type RunEvent = z.infer<typeof runEventSchema>;

export type FeedSource = "run-event" | "run-decision" | "replay";

export interface FeedItem {
  key: string;
  source: FeedSource;
  /** Sort order within a source; larger means newer. For events this is the SSE seq. */
  order: number;
  attemptId: string | null;
  attackId: string | null;
  requestId: string | null;
  system: string | null;
  suite: string | null;
  strategy: string | null;
  budgetQueries: number | null;
  tokenBytes: number | null;
  chainDepth: number | null;
  latencyNs: number | null;
  reasonCode: string | null;
  /** Ground-truth label from the backend; display-only, never sent to an adapter. */
  oracleLabel: OracleLabel | null;
  decision: DecisionValue | null;
  outcome: OutcomeCode | null;
  description: string | null;
  requestAction: string | null;
  requestResource: string | null;
  tokenB64: string | null;
  originalTokenB64: string | null;
  /** Present only for manually replayed attempts (run events omit token bytes). */
  attempt: AttackAttempt | null;
  pending: boolean;
  replaySystem: string | null;
  replaySuite: string | null;
}

const OUTCOME_CODES: readonly OutcomeCode[] = ["TP", "FN", "FP", "TN", "NA"];

export function isOutcomeCode(value: unknown): value is OutcomeCode {
  return typeof value === "string" && (OUTCOME_CODES as readonly string[]).includes(value);
}

export function parseOracleLabel(value: unknown): OracleLabel | null {
  return value === "authorized" || value === "unauthorized" ? value : null;
}

export function parseDecisionValue(value: unknown): DecisionValue | null {
  return value === "allow" || value === "deny" || value === "na" ? value : null;
}

function payloadString(payload: Record<string, unknown>, key: string): string | null {
  const value = payload[key];
  return typeof value === "string" && value.length > 0 ? value : null;
}

function payloadNumber(payload: Record<string, unknown>, key: string): number | null {
  const value = payload[key];
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

export function parseRunEvent(raw: unknown): RunEvent | null {
  let candidate: unknown = raw;
  if (typeof raw === "string") {
    try {
      candidate = JSON.parse(raw);
    } catch {
      return null;
    }
  }
  const parsed = runEventSchema.safeParse(candidate);
  return parsed.success ? parsed.data : null;
}

/** True for event frames that belong in the attempt feed (attack attempts and their decisions). */
export function isAttackFeedEvent(event: RunEvent): boolean {
  if (event.type === "attack_attempt") {
    return payloadString(event.payload, "attack_id") !== null;
  }
  if (event.type === "decision") {
    return payloadString(event.payload, "attack_id") !== null;
  }
  return false;
}

export function resolveOutcome(payload: Record<string, unknown>): OutcomeCode | null {
  if (isOutcomeCode(payload.outcome)) {
    return payload.outcome;
  }
  const oracle = parseOracleLabel(payload.oracle_label);
  const decision = parseDecisionValue(payload.decision);
  if (oracle && decision) {
    return outcomeCodeFromDecision(oracle, decision);
  }
  return null;
}

function feedKey(requestId: string | null, attemptId: string | null): string | null {
  if (requestId) {
    return `request:${requestId}`;
  }
  if (attemptId) {
    return `attempt:${attemptId}`;
  }
  return null;
}

function blankFeedItem(key: string, source: FeedSource, order: number): FeedItem {
  return {
    key,
    source,
    order,
    attemptId: null,
    attackId: null,
    requestId: null,
    system: null,
    suite: null,
    strategy: null,
    budgetQueries: null,
    tokenBytes: null,
    chainDepth: null,
    latencyNs: null,
    reasonCode: null,
    oracleLabel: null,
    decision: null,
    outcome: null,
    description: null,
    requestAction: null,
    requestResource: null,
    tokenB64: null,
    originalTokenB64: null,
    attempt: null,
    pending: true,
    replaySystem: null,
    replaySuite: null,
  };
}

/**
 * Reduce one SSE event into the attempt feed. Non-attack events are ignored.
 * Returns the same array reference when nothing changed.
 */
export function applyRunEventToFeed(items: readonly FeedItem[], event: RunEvent): FeedItem[] {
  if (!isAttackFeedEvent(event)) {
    return items as FeedItem[];
  }
  const payload = event.payload;
  const attackId = payloadString(payload, "attack_id");
  if (!attackId) {
    return items as FeedItem[];
  }
  const requestId = payloadString(payload, "request_id");
  const attemptId = payloadString(payload, "attempt_id");
  const key = feedKey(requestId, attemptId);
  if (!key) {
    return items as FeedItem[];
  }
  const existingIndex = items.findIndex((item) => item.key === key);
  const existing = existingIndex >= 0 ? items[existingIndex] : null;
  const base = existing ?? blankFeedItem(key, "run-event", event.seq);
  const isDecision = event.type === "decision";
  const outcome = isDecision ? (resolveOutcome(payload) ?? base.outcome) : base.outcome;
  const merged: FeedItem = {
    ...base,
    order: existing ? Math.max(existing.order, event.seq) : event.seq,
    attackId: attackId,
    attemptId: attemptId ?? base.attemptId,
    requestId: requestId ?? base.requestId,
    system: payloadString(payload, "system") ?? base.system,
    suite: payloadString(payload, "suite") ?? base.suite,
    strategy: payloadString(payload, "strategy") ?? base.strategy,
    budgetQueries: payloadNumber(payload, "budget_queries") ?? base.budgetQueries,
    tokenBytes: payloadNumber(payload, "token_bytes") ?? base.tokenBytes,
    chainDepth: payloadNumber(payload, "chain_depth") ?? base.chainDepth,
    latencyNs: payloadNumber(payload, "latency_ns") ?? base.latencyNs,
    reasonCode: payloadString(payload, "reason_code") ?? base.reasonCode,
    oracleLabel: parseOracleLabel(payload.oracle_label) ?? base.oracleLabel,
    decision: parseDecisionValue(payload.decision) ?? base.decision,
    outcome,
    pending: isDecision ? false : base.pending,
  };
  if (existingIndex >= 0) {
    const next = [...items];
    next[existingIndex] = merged;
    return next;
  }
  return [...items, merged];
}

export function reduceRunEventsToFeed(events: readonly RunEvent[]): FeedItem[] {
  return events.reduce<FeedItem[]>((items, event) => applyRunEventToFeed(items, event), []);
}

/** Convert attack decision records into feed items (fallback when SSE is unavailable). */
export function decisionFeedItems(records: readonly DecisionRecord[]): FeedItem[] {
  const items: FeedItem[] = [];
  records.forEach((record, index) => {
    if (!record.attack_id) {
      return;
    }
    const key = `request:${record.request_id}`;
    items.push({
      ...blankFeedItem(key, "run-decision", index),
      attemptId: null,
      attackId: record.attack_id,
      requestId: record.request_id,
      system: record.system,
      suite: record.suite,
      strategy: record.strategy ?? null,
      budgetQueries: record.budget_queries ?? null,
      tokenBytes: record.token_bytes,
      chainDepth: record.chain_depth,
      latencyNs: record.latency_ns,
      reasonCode: record.reason_code,
      oracleLabel: record.oracle_label,
      decision: record.decision,
      outcome: outcomeCodeFromDecision(record.oracle_label, record.decision),
      pending: false,
    });
  });
  return items;
}

const SOURCE_RANK: Record<FeedSource, number> = {
  replay: 0,
  "run-event": 1,
  "run-decision": 2,
};

export function compareFeedItems(left: FeedItem, right: FeedItem): number {
  const rank = SOURCE_RANK[left.source] - SOURCE_RANK[right.source];
  if (rank !== 0) {
    return rank;
  }
  if (left.order !== right.order) {
    return right.order - left.order;
  }
  return left.key.localeCompare(right.key);
}

export interface MergeFeedInput {
  eventItems: readonly FeedItem[];
  decisionItems: readonly FeedItem[];
  replayItems: readonly FeedItem[];
}

export function mergeFeedItems({ eventItems, decisionItems, replayItems }: MergeFeedInput): FeedItem[] {
  const byKey = new Map<string, FeedItem>();
  for (const item of eventItems) {
    byKey.set(item.key, item);
  }
  for (const decision of decisionItems) {
    const existing = byKey.get(decision.key);
    if (!existing) {
      byKey.set(decision.key, decision);
      continue;
    }
    const outcome = existing.outcome ?? decision.outcome;
    byKey.set(decision.key, {
      ...existing,
      attemptId: existing.attemptId ?? decision.attemptId,
      system: existing.system ?? decision.system,
      suite: existing.suite ?? decision.suite,
      strategy: existing.strategy ?? decision.strategy,
      budgetQueries: existing.budgetQueries ?? decision.budgetQueries,
      tokenBytes: existing.tokenBytes ?? decision.tokenBytes,
      chainDepth: existing.chainDepth ?? decision.chainDepth,
      latencyNs: existing.latencyNs ?? decision.latencyNs,
      reasonCode: existing.reasonCode ?? decision.reasonCode,
      oracleLabel: existing.oracleLabel ?? decision.oracleLabel,
      decision: existing.decision ?? decision.decision,
      outcome,
      pending: outcome === null ? existing.pending : false,
    });
  }
  for (const replay of replayItems) {
    byKey.set(replay.key, replay);
  }
  return [...byKey.values()].sort(compareFeedItems);
}

export interface ReplayFeedInput {
  attempt: AttackAttempt;
  response: AttackReplayResult;
  system: string;
  suite?: string | null;
  key: string;
  order: number;
}

export function replayFeedItem({
  attempt,
  response,
  system,
  suite,
  key,
  order,
}: ReplayFeedInput): FeedItem {
  const decisionValue = decisionValueFromAllow(response.decision.allow);
  const outcome = isOutcomeCode(response.outcome)
    ? response.outcome
    : outcomeCodeFromDecision(response.oracle_label, decisionValue);
  const decoded = decodeBase64Bytes(attempt.token_b64);
  return {
    ...blankFeedItem(key, "replay", order),
    attemptId: attempt.attempt_id,
    attackId: attempt.attack_id,
    requestId: attempt.request.request_id,
    system,
    suite: suite ?? attempt.suite ?? null,
    tokenBytes: decoded ? decoded.length : null,
    latencyNs: response.latency_ns,
    reasonCode: response.decision.reason_code,
    oracleLabel: response.oracle_label,
    decision: decisionValue,
    outcome,
    description: attempt.description ?? null,
    requestAction: attempt.request.action,
    requestResource: attempt.request.resource,
    tokenB64: attempt.token_b64,
    originalTokenB64: attempt.original_token_b64 ?? null,
    attempt,
    pending: false,
    replaySystem: system,
    replaySuite: suite ?? attempt.suite ?? null,
  };
}

export function createReplayKey(attemptId: string, sequence: number): string {
  return `replay:${attemptId}:${sequence}`;
}

export function announcementForFeedItem(item: FeedItem): string {
  const label = item.attemptId ?? item.attackId ?? item.requestId ?? "attempt";
  if (item.pending || item.outcome === null) {
    return `Attempt ${label} awaiting decision.`;
  }
  const badge = badgeFromOutcomeCode(item.outcome);
  const reason = item.reasonCode ? ` · reason ${item.reasonCode}` : "";
  return `Outcome update: ${label} ${badge.label} (${badge.code})${reason}.`;
}
