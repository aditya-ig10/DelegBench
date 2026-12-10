import { describe, expect, it } from "vitest";

import {
  describeEvent,
  effectiveLens,
  eventTypeLabel,
  filterEventsByLens,
  formatBytes,
  formatLatency,
  formatSimTime,
  isTerminalStatus,
  lensOptionsFromConfig,
  matchesLens,
  matchesOutcomeFilter,
  mergeEvents,
  parseEvent,
  parseScopeSummary,
  parseSseEvent,
} from "../event-model";
import type { RunConfig, SimEvent } from "../types";

const TOKEN_RAW = {
  run_id: "run-a",
  seq: 1,
  t_sim: 0,
  t_wall_ns: 10,
  type: "token_issued",
  actor: "vdap",
  payload: {
    system: "vdap",
    suite: "ed25519",
    seed: 0,
    node_id: "link-0000",
    parent_node_id: null,
    depth: 0,
    chain_depth: 0,
    token_id: "vdap-0-00000000",
    token_bytes: 596,
    scope: {
      resource: "org/**",
      actions: ["read", "write"],
      caveats: { approved: true, max_amount: 10000 },
      expires_at: 3600,
      max_depth: 2,
    },
  },
};

const DECISION_RAW = {
  run_id: "run-a",
  seq: 3,
  t_sim: 0,
  t_wall_ns: 12,
  type: "decision",
  actor: "gateway",
  payload: {
    system: "vdap",
    suite: "ed25519",
    seed: 0,
    request_id: "req-00000",
    decision: "allow",
    reason_code: "allowed",
    oracle_label: "authorized",
    outcome: "TN",
    attack_id: null,
    workload_case: "exact_boundary_scope",
    chain_depth: 0,
    chain_link_ids: ["link-0000"],
    latency_ns: 570667,
    token_bytes: 596,
    budget_queries: null,
    strategy: null,
  },
};

function makeEvent(overrides: Partial<SimEvent> & Pick<SimEvent, "seq" | "type">): SimEvent {
  const parsed = parseEvent({
    run_id: "run-a",
    seq: overrides.seq,
    t_sim: overrides.tSim ?? 0,
    t_wall_ns: 0,
    type: overrides.type,
    actor: overrides.actor ?? "gateway",
    payload: overrides.rawPayload ?? {},
  });
  if (!parsed) {
    throw new Error("fixture did not parse");
  }
  return { ...parsed, ...overrides };
}

function rawEvent(seq: number, type: string, payload: Record<string, unknown>) {
  return {
    run_id: "run-a",
    seq,
    t_sim: 0,
    t_wall_ns: seq,
    type,
    actor: "test",
    payload,
  };
}

describe("parseEvent", () => {
  it("parses token events including nested scope", () => {
    const event = parseEvent(TOKEN_RAW);
    expect(event).not.toBeNull();
    expect(event?.seq).toBe(1);
    expect(event?.token?.nodeId).toBe("link-0000");
    expect(event?.token?.parentNodeId).toBeNull();
    expect(event?.token?.tokenBytes).toBe(596);
    expect(event?.token?.scope?.actions).toEqual(["read", "write"]);
    expect(event?.token?.scope?.caveats).toEqual({ approved: true, max_amount: 10000 });
    expect(event?.token?.scope?.expiresAt).toBe(3600);
    expect(event?.token?.scope?.maxDepth).toBe(2);
    expect(event?.decision).toBeNull();
  });

  it("parses decision events with all outcome fields", () => {
    const event = parseEvent(DECISION_RAW);
    expect(event?.decision).toMatchObject({
      system: "vdap",
      requestId: "req-00000",
      decision: "allow",
      reasonCode: "allowed",
      oracleLabel: "authorized",
      outcome: "TN",
      attackId: null,
      chainLinkIds: ["link-0000"],
      latencyNs: 570667,
    });
  });

  it("normalises unknown decision/outcome values without throwing", () => {
    const event = parseEvent({
      ...DECISION_RAW,
      payload: { ...DECISION_RAW.payload, decision: "maybe", outcome: "??", oracle_label: "huh" },
    });
    expect(event?.decision?.decision).toBe("na");
    expect(event?.decision?.outcome).toBe("NA");
    expect(event?.decision?.oracleLabel).toBe("unknown");
    expect(event?.decision?.reasonCode).toBe("allowed");
  });

  it("normalises legacy caveat arrays into a map", () => {
    const scope = parseScopeSummary({ resource: "x", actions: ["read"], caveats: ["approved"] });
    expect(scope?.caveats).toEqual({ approved: true });
  });

  it("returns null for unusable records", () => {
    expect(parseEvent(null)).toBeNull();
    expect(parseEvent({ type: "decision" })).toBeNull();
    expect(parseEvent({ seq: 1 })).toBeNull();
    expect(parseEvent("not an object")).toBeNull();
  });

  it("parses SSE frames and tolerates malformed JSON", () => {
    const event = parseSseEvent(JSON.stringify(TOKEN_RAW), "fallback");
    expect(event?.runId).toBe("run-a");
    expect(parseSseEvent("{nope")).toBeNull();
    expect(parseSseEvent("null")).toBeNull();
    expect(parseSseEvent(JSON.stringify({ ...TOKEN_RAW, run_id: undefined }), "fallback")?.runId).toBe(
      "fallback",
    );
  });

  it("keeps alert and attack attempt payloads typed", () => {
    const alert = parseEvent(
      rawEvent(9, "alert", { attack_id: "replay", reason_code: "replay_detected" }),
    );
    expect(alert?.alert).toMatchObject({ attackId: "replay", reasonCode: "replay_detected" });
    const attempt = parseEvent(
      rawEvent(8, "attack_attempt", {
        attack_id: "scope_widening",
        class_id: "scope_widening",
        required_defense_cap: "attenuation",
        request_id: "req-x",
        chain_link_ids: ["a", "b"],
      }),
    );
    expect(attempt?.attackAttempt).toMatchObject({
      attackId: "scope_widening",
      classId: "scope_widening",
      requiredDefenseCap: "attenuation",
      chainLinkIds: ["a", "b"],
    });
  });

  it("drops token events without a node id", () => {
    const event = parseEvent(rawEvent(2, "token_issued", { system: "vdap" }));
    expect(event?.token).toBeNull();
  });
});

describe("mergeEvents", () => {
  it("sorts by seq and deduplicates retransmitted events", () => {
    const a = makeEvent({ seq: 2, type: "invoke" });
    const b = makeEvent({ seq: 0, type: "run_started" });
    const merged = mergeEvents([a], [b, a]);
    expect(merged.map((event) => event.seq)).toEqual([0, 2]);
    expect(mergeEvents(merged, [a, b])).toBe(merged);
  });

  it("returns the original array when nothing was added", () => {
    const a = makeEvent({ seq: 1, type: "invoke" });
    const existing = [a];
    expect(mergeEvents(existing, [])).toBe(existing);
    expect(mergeEvents(existing, [a])).toBe(existing);
  });
});

describe("lens helpers", () => {
  const config = {
    systems: ["vdap", "rfc8693"],
    suites: ["ed25519", "mldsa65"],
    seed: 7,
    n_seeds: 3,
    depth: 2,
    fan_out: 2,
    workload_preset: "quick",
    narrowing_strategy: "uniform",
  } satisfies RunConfig;

  it("expands seed ranges", () => {
    expect(lensOptionsFromConfig(config)).toEqual({
      systems: ["vdap", "rfc8693"],
      suites: ["ed25519", "mldsa65"],
      seeds: [7, 8, 9],
    });
    expect(lensOptionsFromConfig(null)).toEqual({ systems: [], suites: [], seeds: [] });
  });

  it("falls back to the first option when a choice is not in the run config", () => {
    expect(effectiveLens(config, null)).toEqual({ system: "vdap", suite: "ed25519", seed: 7 });
    expect(effectiveLens(config, { system: "rfc8693", suite: "mldsa65", seed: 9 })).toEqual({
      system: "rfc8693",
      suite: "mldsa65",
      seed: 9,
    });
    expect(effectiveLens(config, { system: "macaroon", seed: 99 })).toEqual({
      system: "vdap",
      suite: "ed25519",
      seed: 7,
    });
  });

  it("filters events by system/suite/seed and keeps run-level events", () => {
    const vdapToken = parseEvent({ ...TOKEN_RAW, seq: 1 });
    const otherToken = parseEvent({
      ...TOKEN_RAW,
      seq: 2,
      payload: { ...TOKEN_RAW.payload, system: "rfc8693", seed: 8 },
    });
    if (!vdapToken || !otherToken) {
      throw new Error("fixture");
    }
    const started = parseEvent(rawEvent(0, "run_started", { systems: ["vdap", "rfc8693"] }));
    if (!started) {
      throw new Error("fixture");
    }
    const all = [started, vdapToken, otherToken];
    expect(matchesLens(vdapToken, { system: "vdap", suite: "ed25519", seed: 0 })).toBe(true);
    expect(matchesLens(otherToken, { system: "vdap", suite: "ed25519", seed: 0 })).toBe(false);
    expect(filterEventsByLens(all, { system: "vdap", suite: "ed25519", seed: 0 })).toEqual([
      started,
      vdapToken,
    ]);
    expect(filterEventsByLens(all, null)).toHaveLength(3);
  });
});

describe("event formatting and filters", () => {
  it("formats bytes, latency and simulated time", () => {
    expect(formatBytes(596)).toBe("596 B");
    expect(formatBytes(1726)).toBe("1.7 kB");
    expect(formatBytes(null)).toBe("—");
    expect(formatLatency(570667)).toBe("570.7 µs");
    expect(formatLatency(2_000_000)).toBe("2.00 ms");
    expect(formatLatency(900)).toBe("900 ns");
    expect(formatSimTime(0)).toBe("0 s");
    expect(formatSimTime(0.004508084)).toBe("0.005 s");
    expect(formatSimTime(3541)).toBe("3541.0 s");
    expect(formatSimTime(null)).toBe("—");
  });

  it("describes every event family", () => {
    const token = parseEvent(TOKEN_RAW);
    const decision = parseEvent(DECISION_RAW);
    if (!token || !decision) {
      throw new Error("fixture");
    }
    expect(describeEvent(token)).toContain("Token issued");
    expect(describeEvent(token)).toContain("org/**");
    expect(describeEvent(decision)).toContain("ALLOW");
    expect(describeEvent(decision)).toContain("outcome TN");
    const revoked = parseEvent(
      rawEvent(4, "revoked", { requested_ids: ["link-0001"], applied_ids: ["link-0001"] }),
    );
    if (!revoked) {
      throw new Error("fixture");
    }
    expect(describeEvent(revoked)).toContain("Revoked");
    const finished = parseEvent(
      rawEvent(5, "run_finished", { status: "completed", n_decisions: 12, n_systems: 2 }),
    );
    if (!finished) {
      throw new Error("fixture");
    }
    expect(describeEvent(finished)).toContain("Run completed");
    expect(eventTypeLabel("decision")).toBe("Decision");
    expect(eventTypeLabel("custom_event")).toBe("custom_event");
  });

  it("categorises outcome filters", () => {
    const allow = parseEvent(DECISION_RAW);
    const denyRaw = {
      ...DECISION_RAW,
      seq: 4,
      payload: { ...DECISION_RAW.payload, decision: "deny", reason_code: "out_of_scope", outcome: "TP" },
    };
    const deny = parseEvent(denyRaw);
    const fnRaw = {
      ...DECISION_RAW,
      seq: 5,
      payload: {
        ...DECISION_RAW.payload,
        decision: "allow",
        outcome: "FN",
        attack_id: "replay",
        oracle_label: "unauthorized",
      },
    };
    const fn = parseEvent(fnRaw);
    const fpRaw = {
      ...DECISION_RAW,
      seq: 6,
      payload: { ...DECISION_RAW.payload, decision: "deny", outcome: "FP", oracle_label: "authorized" },
    };
    const fp = parseEvent(fpRaw);
    const alert = parseEvent(rawEvent(7, "alert", { attack_id: "replay", reason_code: "replay" }));
    const token = parseEvent(TOKEN_RAW);
    if (!allow || !deny || !fn || !fp || !alert || !token) {
      throw new Error("fixture");
    }
    const events = [allow, deny, fn, fp, alert, token];
    expect(events.filter((event) => matchesOutcomeFilter(event, "all"))).toHaveLength(6);
    expect(events.filter((event) => matchesOutcomeFilter(event, "allow"))).toEqual([allow, fn]);
    expect(events.filter((event) => matchesOutcomeFilter(event, "deny"))).toEqual([deny, fp]);
    expect(events.filter((event) => matchesOutcomeFilter(event, "attack_succeeded"))).toEqual([
      fn,
      alert,
    ]);
    expect(events.filter((event) => matchesOutcomeFilter(event, "false_denial"))).toEqual([fp]);
  });

  it("identifies terminal run statuses", () => {
    expect(isTerminalStatus("completed")).toBe(true);
    expect(isTerminalStatus("failed")).toBe(true);
    expect(isTerminalStatus("cancelled")).toBe(true);
    expect(isTerminalStatus("running")).toBe(false);
    expect(isTerminalStatus("queued")).toBe(false);
    expect(isTerminalStatus(null)).toBe(false);
  });
});
