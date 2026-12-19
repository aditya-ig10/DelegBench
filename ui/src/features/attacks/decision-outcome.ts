import type { DecisionValue, OracleLabel, OutcomeCode } from "./types";

export type OutcomeBadgeKind =
  | "blocked"
  | "succeeded"
  | "na"
  | "false_denial"
  | "allowed";

export interface OutcomeBadgeInfo {
  kind: OutcomeBadgeKind;
  label: string;
  code: OutcomeCode;
  description: string;
}

const OUTCOME_INFO: Record<OutcomeBadgeKind, Omit<OutcomeBadgeInfo, "code">> = {
  blocked: {
    kind: "blocked",
    label: "blocked",
    description: "Unauthorized request was denied by the gateway (true positive).",
  },
  succeeded: {
    kind: "succeeded",
    label: "succeeded",
    description: "Attack succeeded: the gateway allowed an unauthorized request (false negative).",
  },
  na: {
    kind: "na",
    label: "na",
    description: "Decision was not applicable (excluded from metrics).",
  },
  false_denial: {
    kind: "false_denial",
    label: "false denial",
    description: "Authorized request was denied by the gateway (false positive).",
  },
  allowed: {
    kind: "allowed",
    label: "allowed",
    description: "Authorized request was allowed by the gateway (true negative).",
  },
};

const KIND_BY_CODE: Record<OutcomeCode, OutcomeBadgeKind> = {
  TP: "blocked",
  FN: "succeeded",
  FP: "false_denial",
  TN: "allowed",
  NA: "na",
};

export function outcomeCodeFromDecision(
  oracleLabel: OracleLabel,
  decision: DecisionValue,
): OutcomeCode {
  if (decision === "na") {
    return "NA";
  }
  if (oracleLabel === "unauthorized") {
    return decision === "deny" ? "TP" : "FN";
  }
  return decision === "allow" ? "TN" : "FP";
}

export function badgeFromOutcomeCode(code: OutcomeCode): OutcomeBadgeInfo {
  const info = OUTCOME_INFO[KIND_BY_CODE[code]];
  return { ...info, code };
}

export function badgeFromDecisionRecord(record: {
  oracle_label: OracleLabel;
  decision: DecisionValue;
}): OutcomeBadgeInfo {
  return badgeFromOutcomeCode(outcomeCodeFromDecision(record.oracle_label, record.decision));
}

export function decisionValueFromAllow(allow: boolean): DecisionValue {
  return allow ? "allow" : "deny";
}

export function formatLatencyNs(ns: number | null | undefined): string {
  if (ns === null || ns === undefined || !Number.isFinite(ns) || ns < 0) {
    return "—";
  }
  if (ns < 1_000) {
    return `${Math.round(ns)} ns`;
  }
  if (ns < 1_000_000) {
    return `${(ns / 1_000).toFixed(1)} µs`;
  }
  if (ns < 1_000_000_000) {
    return `${(ns / 1_000_000).toFixed(2)} ms`;
  }
  return `${(ns / 1_000_000_000).toFixed(2)} s`;
}

export function formatByteCount(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes) || bytes < 0) {
    return "—";
  }
  return `${Math.trunc(bytes).toLocaleString("en-US")} B`;
}

export function formatQueryCount(queries: number | null | undefined): string {
  if (queries === null || queries === undefined || !Number.isFinite(queries)) {
    return "—";
  }
  return Math.trunc(queries).toLocaleString("en-US");
}

export function formatRatePercent(rate: number | null | undefined, digits = 1): string {
  if (rate === null || rate === undefined || !Number.isFinite(rate)) {
    return "—";
  }
  return `${(rate * 100).toFixed(digits)}%`;
}

export function formatPercentValue(value: number | null | undefined, digits = 1): string {
  if (value === null || value === undefined || !Number.isFinite(value)) {
    return "—";
  }
  return `${value.toFixed(digits)}%`;
}
