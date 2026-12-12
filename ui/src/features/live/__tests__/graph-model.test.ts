import { beforeEach, describe, expect, it } from "vitest";

import { parseEvent } from "../event-model";
import {
  AUTHORITY_NODE_ID,
  GATEWAY_NODE_ID,
  attackerNodeId,
  attackEdgeId,
  buildLiveGraph,
  describeChainLinks,
  describeScopeSummary,
  formatCaveats,
  graphTopologyKey,
  invokeEdgeId,
  linkNodeId,
  sortedGraphEdges,
  sortedGraphNodes,
  stateForDecision,
  stateLabel,
  tokenEdgeId,
} from "../graph-model";
import type { DecisionValue, EntityState, Outcome, SimEvent } from "../types";

let seq = 0;

function event(type: string, payload: Record<string, unknown>, actor = "gateway"): SimEvent {
  const parsed = parseEvent({
    run_id: "run-test",
    seq,
    t_sim: 0,
    t_wall_ns: seq,
    type,
    actor,
    payload,
  });
  seq += 1;
  if (!parsed) {
    throw new Error(`bad fixture: ${type}`);
  }
  return parsed;
}

function token(
  type: "token_issued" | "delegated",
  nodeId: string,
  parent: string | null,
  depth: number,
  tokenId: string,
  options: { system?: string; seed?: number; suite?: string } = {},
): SimEvent {
  const system = options.system ?? "vdap";
  return event(
    type,
    {
      system,
      suite: options.suite ?? "ed25519",
      seed: options.seed ?? 0,
      node_id: nodeId,
      parent_node_id: parent,
      depth,
      chain_depth: depth,
      token_id: tokenId,
      token_bytes: 500 + depth * 100,
      scope: {
        resource: depth === 0 ? "org/**" : `org/n${depth}/**`,
        actions: ["read", "write"],
        caveats: { region: "us", max_amount: 1000 + depth },
        expires_at: 3600,
        max_depth: 3,
      },
    },
    system,
  );
}

interface DecisionOptions {
  decision?: DecisionValue;
  reason?: string;
  outcome?: Outcome;
  requestId?: string;
  attackId?: string | null;
  system?: string;
  seed?: number;
  suite?: string;
}

function decision(chain: string[], options: DecisionOptions = {}): SimEvent {
  const decisionValue = options.decision ?? "allow";
  return event("decision", {
    system: options.system ?? "vdap",
    suite: options.suite ?? "ed25519",
    seed: options.seed ?? 0,
    request_id: options.requestId ?? "req-00000",
    decision: decisionValue,
    reason_code: options.reason ?? (decisionValue === "allow" ? "allowed" : "out_of_scope"),
    oracle_label: decisionValue === "allow" ? "authorized" : "unauthorized",
    outcome: options.outcome ?? (decisionValue === "allow" ? "TN" : "TP"),
    attack_id: options.attackId ?? null,
    workload_case: "exact_boundary_scope",
    chain_depth: Math.max(0, chain.length - 1),
    chain_link_ids: chain,
    latency_ns: 1000,
    token_bytes: 800,
    budget_queries: null,
    strategy: null,
  });
}

beforeEach(() => {
  seq = 0;
});

describe("buildLiveGraph", () => {
  it("starts with authority and gateway nodes only", () => {
    const graph = buildLiveGraph([]);
    expect(graph.nodes.map((node) => node.id).sort()).toEqual([AUTHORITY_NODE_ID, GATEWAY_NODE_ID]);
    expect(graph.edges).toHaveLength(0);
    expect(graph.lastDecision).toBeNull();
  });

  it("turns token events into issue/delegate edges and link nodes", () => {
    const events = [
      token("token_issued", "link-0000", null, 0, "vdap-0-00000000"),
      token("delegated", "link-0001", "link-0000", 1, "vdap-0-00000001"),
    ];
    const graph = buildLiveGraph(events);
    const root = graph.nodes.find((node) => node.id === linkNodeId("link-0000"));
    const child = graph.nodes.find((node) => node.id === linkNodeId("link-0001"));
    expect(root).toMatchObject({
      kind: "link",
      label: "link-0000",
      depth: 0,
      tokenId: "vdap-0-00000000",
      tokenBytes: 500,
      state: "valid",
      parentNodeId: null,
    });
    expect(child).toMatchObject({ depth: 1, parentNodeId: "link-0000", state: "valid" });

    const issue = graph.edges.find((edge) => edge.id === tokenEdgeId("issue", "link-0000"));
    const delegate = graph.edges.find((edge) => edge.id === tokenEdgeId("delegate", "link-0001"));
    expect(issue).toMatchObject({
      source: AUTHORITY_NODE_ID,
      target: linkNodeId("link-0000"),
      kind: "issue",
      state: "valid",
      arrowKind: "token",
    });
    expect(issue?.label).toContain("org/**");
    expect(issue?.label).toContain("500 B");
    expect(delegate).toMatchObject({
      source: linkNodeId("link-0000"),
      target: linkNodeId("link-0001"),
      kind: "delegate",
    });
    expect(delegate?.label).toContain("org/n1/**");
    expect(graph.tokenNodeMap).toEqual({
      "vdap-0-00000000": "link-0000",
      "vdap-0-00000001": "link-0001",
    });
  });

  it("attaches decisions to chain links, token edges and the leaf invite edge", () => {
    const events = [
      token("token_issued", "link-0000", null, 0, "vdap-0-00000000"),
      token("delegated", "link-0001", "link-0000", 1, "vdap-0-00000001"),
      event("invoke", {
        system: "vdap",
        suite: "ed25519",
        seed: 0,
        request_id: "req-00001",
        resource: "org/n1/doc",
        action: "read",
        workload_case: "authorized_normal",
      }),
      decision(["link-0000", "link-0001"], { requestId: "req-00001", decision: "deny", reason: "out_of_scope" }),
    ];
    const graph = buildLiveGraph(events);
    const child = graph.nodes.find((node) => node.id === linkNodeId("link-0001"));
    expect(child).toMatchObject({
      state: "denied",
      reasonCode: "out_of_scope",
      decision: "deny",
      decisionCount: 1,
      denyCount: 1,
      allowCount: 0,
    });
    expect(child?.decisions[0]?.requestId).toBe("req-00001");
    const invoke = graph.edges.find((edge) => edge.id === invokeEdgeId("link-0001"));
    expect(invoke).toMatchObject({
      source: linkNodeId("link-0001"),
      target: GATEWAY_NODE_ID,
      kind: "invoke",
      state: "denied",
      reasonCode: "out_of_scope",
      decisionCount: 1,
      denyCount: 1,
    });
    expect(invoke?.label).toBe("invoke read org/n1/doc");
    expect(invoke?.lastDecision?.requestId).toBe("req-00001");
    const rootEdge = graph.edges.find((edge) => edge.id === tokenEdgeId("issue", "link-0000"));
    expect(rootEdge?.state).toBe("denied");
    expect(graph.nodes.find((node) => node.id === GATEWAY_NODE_ID)).toMatchObject({
      decisionCount: 1,
      allowCount: 0,
      denyCount: 1,
      state: "valid",
    });
    expect(graph.lastDecision?.requestId).toBe("req-00001");
    expect(graph.decisions).toHaveLength(1);
  });

  it("lets the latest decision win on each entity", () => {
    const events = [
      token("token_issued", "link-0000", null, 0, "vdap-0-00000000"),
      decision(["link-0000"], { decision: "allow", requestId: "req-0" }),
      decision(["link-0000"], { decision: "deny", requestId: "req-1", reason: "expired" }),
      decision(["link-0000"], { decision: "allow", requestId: "req-2" }),
    ];
    const graph = buildLiveGraph(events);
    const node = graph.nodes.find((entry) => entry.id === linkNodeId("link-0000"));
    expect(node).toMatchObject({ state: "allowed", reasonCode: "allowed", decisionCount: 3, allowCount: 2, denyCount: 1 });
    const invoke = graph.edges.find((edge) => edge.id === invokeEdgeId("link-0000"));
    expect(invoke?.state).toBe("allowed");
    expect(invoke?.lastDecision?.requestId).toBe("req-2");
    expect(invoke?.decisions.map((entry) => entry.requestId)).toEqual(["req-2", "req-1", "req-0"]);
  });

  it("marks revoked links and token edges, and reports denied-revoked decisions as revoked", () => {
    const events = [
      token("token_issued", "link-0000", null, 0, "vdap-0-00000000"),
      token("delegated", "link-0001", "link-0000", 1, "vdap-0-00000001"),
      event("revoked", {
        system: "vdap",
        suite: "ed25519",
        seed: 0,
        request_id: "req-00017",
        requested_ids: ["link-0001"],
        applied_ids: ["link-0001"],
      }),
      decision(["link-0000", "link-0001"], {
        decision: "deny",
        reason: "revoked",
        requestId: "req-00018",
      }),
    ];
    const graph = buildLiveGraph(events);
    const child = graph.nodes.find((node) => node.id === linkNodeId("link-0001"));
    expect(child).toMatchObject({ state: "revoked", reasonCode: "revoked", revokedAtSeq: 2 });
    expect(graph.revokedNodeIds).toEqual(["link-0001"]);
    const delegate = graph.edges.find((edge) => edge.id === tokenEdgeId("delegate", "link-0001"));
    expect(delegate?.state).toBe("revoked");
    expect(delegate?.reasonCode).toBe("revoked");
    const invoke = graph.edges.find((edge) => edge.id === invokeEdgeId("link-0001"));
    expect(invoke?.state).toBe("revoked");
  });

  it("resolves adapter token ids in attack chains to workload links", () => {
    const events = [
      token("token_issued", "link-0000", null, 0, "vdap-7-00000000"),
      token("delegated", "link-0001", "link-0000", 1, "vdap-7-00000001"),
      token("delegated", "link-0002", "link-0001", 2, "vdap-7-00000002"),
      event("attack_attempt", {
        system: "vdap",
        suite: "ed25519",
        seed: 7,
        attack_id: "scope_widening",
        class_id: "scope_widening",
        required_defense_cap: "attenuation",
        request_id: "req-attack",
        attempt_id: "scope_widening:7:00",
        chain_depth: 2,
        chain_link_ids: ["vdap-7-00000000", "vdap-7-00000001", "vdap-7-00000002"],
        token_bytes: 1726,
      }, "attacker"),
      decision(["vdap-7-00000000", "vdap-7-00000001", "vdap-7-00000002"], {
        decision: "deny",
        reason: "identity_invalid",
        attackId: "scope_widening",
        requestId: "req-attack",
      }),
    ];
    const graph = buildLiveGraph(events);
    const attacker = graph.nodes.find((node) => node.id === attackerNodeId("scope_widening"));
    expect(attacker).toMatchObject({
      kind: "attacker",
      state: "attacker",
      attackClass: "scope_widening",
      defenseCap: "attenuation",
      decisionCount: 1,
      denyCount: 1,
    });
    const attackEdge = graph.edges.find((edge) => edge.id === attackEdgeId("scope_widening"));
    expect(attackEdge).toMatchObject({
      source: attackerNodeId("scope_widening"),
      target: GATEWAY_NODE_ID,
      kind: "attack",
      arrowKind: "attack",
      state: "denied",
      reasonCode: "identity_invalid",
    });
    const leaf = graph.nodes.find((node) => node.id === linkNodeId("link-0002"));
    expect(leaf?.state).toBe("denied");
    const invoke = graph.edges.find((edge) => edge.id === invokeEdgeId("link-0002"));
    expect(invoke?.state).toBe("denied");
    expect(invoke?.attackId).toBe("scope_widening");
    expect(
      describeChainLinks(graph, ["vdap-7-00000000", "vdap-7-00000001", "vdap-7-00000002"]),
    ).toEqual(["link-0000", "link-0001", "link-0002"]);
    // Gateway state stays valid because the attack was denied.
    expect(graph.nodes.find((node) => node.id === GATEWAY_NODE_ID)?.state).toBe("valid");
  });

  it("flags the gateway and attacker edge when an attack succeeds (FN)", () => {
    const events = [
      token("token_issued", "link-0000", null, 0, "vdap-0-00000000"),
      event("attack_attempt", {
        attack_id: "replay",
        class_id: "replay",
        request_id: "req-x",
        chain_link_ids: ["link-0000"],
      }, "attacker"),
      decision(["link-0000"], {
        decision: "allow",
        outcome: "FN",
        reason: "replayed",
        attackId: "replay",
        requestId: "req-x",
      }),
    ];
    const graph = buildLiveGraph(events);
    const edge = graph.edges.find((entry) => entry.id === attackEdgeId("replay"));
    expect(edge?.state).toBe("attacker");
    const gateway = graph.nodes.find((node) => node.id === GATEWAY_NODE_ID);
    expect(gateway).toMatchObject({ state: "attacker", fnCount: 1, reasonCode: "replayed" });
    const attacker = graph.nodes.find((node) => node.id === attackerNodeId("replay"));
    expect(attacker).toMatchObject({ state: "attacker", fnCount: 1, reasonCode: "replayed" });
    const node = graph.nodes.find((entry) => entry.id === linkNodeId("link-0000"));
    expect(node?.state).toBe("attacker");
    expect(node?.fnCount).toBe(1);
  });

  it("creates an attacker node and in-flight attack edge on attack_attempt alone", () => {
    const graph = buildLiveGraph([
      event(
        "attack_attempt",
        {
          attack_id: "forged_signature",
          class_id: "forged_signature",
          required_defense_cap: "signature_integrity",
        },
        "attacker",
      ),
    ]);
    expect(graph.nodes.find((node) => node.id === attackerNodeId("forged_signature"))?.kind).toBe(
      "attacker",
    );
    expect(graph.edges.find((edge) => edge.id === attackEdgeId("forged_signature"))?.state).toBe(
      "attacker",
    );
  });

  it("treats alert events as a breached gateway", () => {
    const graph = buildLiveGraph([
      event("alert", { attack_id: "replay", reason_code: "replay_succeeded" }),
    ]);
    expect(graph.nodes.find((node) => node.id === GATEWAY_NODE_ID)?.state).toBe("attacker");
    expect(graph.edges.find((edge) => edge.id === attackEdgeId("replay"))?.reasonCode).toBe(
      "replay_succeeded",
    );
  });

  it("filters events by lens", () => {
    const events = [
      token("token_issued", "link-0000", null, 0, "vdap-0-00000000", { system: "vdap" }),
      token("token_issued", "link-0000", null, 0, "rfc-0-00000000", { system: "rfc8693" }),
      decision(["link-0000"], { system: "rfc8693", decision: "deny", requestId: "req-rfc" }),
    ];
    const graph = buildLiveGraph(events, { system: "vdap", suite: "ed25519", seed: 0 });
    expect(graph.nodes.find((node) => node.id === linkNodeId("link-0000"))?.system).toBe("vdap");
    const invoke = graph.edges.find((edge) => edge.id === invokeEdgeId("link-0000"));
    expect(invoke).toBeUndefined();
    expect(graph.decisions).toHaveLength(0);
  });

  it("caps per-entity decision history but keeps full counters", () => {
    const events = [token("token_issued", "link-0000", null, 0, "vdap-0-00000000")];
    for (let index = 0; index < 12; index += 1) {
      events.push(decision(["link-0000"], { requestId: `req-${index}` }));
    }
    const graph = buildLiveGraph(events);
    const node = graph.nodes.find((entry) => entry.id === linkNodeId("link-0000"));
    expect(node?.decisions).toHaveLength(8);
    expect(node?.decisions[0]?.requestId).toBe("req-11");
    expect(node?.decisionCount).toBe(12);
    expect(node?.allowCount).toBe(12);
    expect(graph.decisions).toHaveLength(12);
  });
});

describe("graph helpers", () => {
  it("maps decisions to states", () => {
    const base = decision(["link-0000"]);
    const withDecision = (patch: Partial<DecisionOptions>): SimEvent =>
      decision(["link-0000"], patch);
    const states: Array<[SimEvent, EntityState]> = [
      [base, "allowed"],
      [withDecision({ decision: "deny", reason: "out_of_scope" }), "denied"],
      [withDecision({ decision: "deny", reason: "revoked" }), "revoked"],
      [withDecision({ decision: "allow", outcome: "FN" }), "attacker"],
      [withDecision({ decision: "deny", outcome: "FN" }), "attacker"],
    ];
    for (const [fixture, expected] of states) {
      if (!fixture.decision) {
        throw new Error("fixture");
      }
      expect(stateForDecision(fixture.decision)).toBe(expected);
    }
    expect(stateLabel("allowed")).toBe("Allowed");
    expect(stateLabel("denied")).toBe("Denied");
    expect(stateLabel("revoked")).toBe("Revoked");
    expect(stateLabel("attacker")).toBe("Attacker");
    expect(stateLabel("valid")).toBe("Valid");
  });

  it("computes a stable topology key across state changes", () => {
    const tokenEvents = [
      token("token_issued", "link-0000", null, 0, "vdap-0-00000000"),
      token("delegated", "link-0001", "link-0000", 1, "vdap-0-00000001"),
      decision(["link-0000", "link-0001"], { decision: "allow", requestId: "req-1" }),
    ];
    const before = buildLiveGraph(tokenEvents);
    const after = buildLiveGraph([
      ...tokenEvents,
      decision(["link-0000", "link-0001"], { decision: "deny", requestId: "req-2" }),
    ]);
    expect(graphTopologyKey(after)).toBe(graphTopologyKey(before));
    const extended = buildLiveGraph([
      ...tokenEvents,
      token("delegated", "link-0002", "link-0001", 2, "vdap-0-00000002"),
    ]);
    expect(graphTopologyKey(extended)).not.toBe(graphTopologyKey(before));
  });

  it("sorts nodes and edges for list presentation", () => {
    const events = [
      token("token_issued", "link-0000", null, 0, "vdap-0-00000000"),
      token("delegated", "link-0001", "link-0000", 1, "vdap-0-00000001"),
      token("delegated", "link-0002", "link-0001", 2, "vdap-0-00000002"),
      event("attack_attempt", { attack_id: "replay", class_id: "replay" }, "attacker"),
      decision(["link-0000"], { requestId: "req-0" }),
    ];
    const graph = buildLiveGraph(events);
    expect(sortedGraphNodes(graph).map((node) => node.id)).toEqual([
      AUTHORITY_NODE_ID,
      linkNodeId("link-0000"),
      linkNodeId("link-0001"),
      linkNodeId("link-0002"),
      GATEWAY_NODE_ID,
      attackerNodeId("replay"),
    ]);
    expect(sortedGraphEdges(graph).map((edge) => edge.kind)).toEqual([
      "issue",
      "delegate",
      "delegate",
      "invoke",
      "attack",
    ]);
  });

  it("formats caveats and scope descriptions", () => {
    expect(formatCaveats({ approved: true, region: "us", max: 100 })).toBe(
      "approved=true, region=us, max=100",
    );
    expect(formatCaveats({})).toBe("none");
    const description = describeScopeSummary({
      resource: "org/**",
      actions: ["read", "write"],
      caveats: { region: "us" },
      expiresAt: 3600,
      maxDepth: 2,
    });
    expect(description).toContain("Resource: org/**");
    expect(description).toContain("Actions: read, write");
    expect(description).toContain("Caveats: region=us");
    expect(description).toContain("Expires at: 3600 s (t_sim)");
    expect(description).toContain("Max depth: 2");
    expect(describeScopeSummary(null)).toBe("Scope unavailable for this entity.");
  });
});
