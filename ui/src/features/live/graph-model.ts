import { formatBytes, matchesLens, TOKEN_EVENT_TYPES } from "./event-model";
import type {
  DecisionInfo,
  DecisionValue,
  EntityState,
  InvokeInfo,
  RunLens,
  ScopeSummary,
  SimEvent,
  TokenEventInfo,
} from "./types";

export const AUTHORITY_NODE_ID = "authority";
export const GATEWAY_NODE_ID = "gateway";
const MAX_ENTITY_DECISIONS = 8;

export type LiveNodeKind = "authority" | "link" | "gateway" | "attacker";
export type LiveEdgeKind = "issue" | "delegate" | "invoke" | "attack";
export type EdgeArrowKind = "token" | "invoke" | "attack";

export interface LiveNode {
  id: string;
  kind: LiveNodeKind;
  label: string;
  sublabel: string;
  state: EntityState;
  stateSeq: number;
  reasonCode: string | null;
  decision: DecisionValue | null;
  nodeId: string | null;
  parentNodeId: string | null;
  depth: number | null;
  tokenId: string | null;
  tokenBytes: number | null;
  scope: ScopeSummary | null;
  revokedAtSeq: number | null;
  decisions: DecisionInfo[];
  decisionCount: number;
  allowCount: number;
  denyCount: number;
  fnCount: number;
  lastDecisionSeq: number | null;
  system: string | null;
  suite: string | null;
  seed: number | null;
  attackClass: string | null;
  defenseCap: string | null;
}

export interface LiveEdge {
  id: string;
  kind: LiveEdgeKind;
  source: string;
  target: string;
  label: string;
  state: EntityState;
  stateSeq: number;
  reasonCode: string | null;
  decision: DecisionValue | null;
  lastSeq: number | null;
  tokenBytes: number | null;
  nodeId: string | null;
  parentNodeId: string | null;
  attackId: string | null;
  scope: ScopeSummary | null;
  arrowKind: EdgeArrowKind;
  decisions: DecisionInfo[];
  decisionCount: number;
  allowCount: number;
  denyCount: number;
  lastDecision: DecisionInfo | null;
}

export interface LiveGraph {
  nodes: LiveNode[];
  edges: LiveEdge[];
  decisions: DecisionInfo[];
  lastDecision: DecisionInfo | null;
  revokedNodeIds: string[];
  tokenNodeMap: Record<string, string>;
}

export function linkNodeId(nodeId: string): string {
  return `link:${nodeId}`;
}

export function attackerNodeId(attackId: string): string {
  return `attacker:${attackId}`;
}

export function invokeEdgeId(linkId: string): string {
  return `invoke:${linkId}`;
}

export function attackEdgeId(attackId: string): string {
  return `attack:${attackId}`;
}

export function tokenEdgeId(kind: "issue" | "delegate", nodeId: string): string {
  return `${kind}:${nodeId}`;
}

/** Map a gateway decision to the visual state of the nodes and edges it touches. */
export function stateForDecision(decision: DecisionInfo): EntityState {
  if (decision.outcome === "FN") {
    return "attacker";
  }
  if (decision.decision === "allow") {
    return "allowed";
  }
  if (decision.decision === "deny") {
    return decision.reasonCode.toLowerCase().includes("revok") ? "revoked" : "denied";
  }
  return "valid";
}

export function stateLabel(state: EntityState): string {
  switch (state) {
    case "allowed":
      return "Allowed";
    case "denied":
      return "Denied";
    case "revoked":
      return "Revoked";
    case "attacker":
      return "Attacker";
    default:
      return "Valid";
  }
}

function makeAuthorityNode(): LiveNode {
  return {
    id: AUTHORITY_NODE_ID,
    kind: "authority",
    label: "Root authority",
    sublabel: "Root trust anchor",
    state: "valid",
    stateSeq: -1,
    reasonCode: null,
    decision: null,
    nodeId: null,
    parentNodeId: null,
    depth: null,
    tokenId: null,
    tokenBytes: null,
    scope: null,
    revokedAtSeq: null,
    decisions: [],
    decisionCount: 0,
    allowCount: 0,
    denyCount: 0,
    fnCount: 0,
    lastDecisionSeq: null,
    system: null,
    suite: null,
    seed: null,
    attackClass: null,
    defenseCap: null,
  };
}

function makeGatewayNode(): LiveNode {
  return {
    id: GATEWAY_NODE_ID,
    kind: "gateway",
    label: "Gateway",
    sublabel: "Policy decision point",
    state: "valid",
    stateSeq: -1,
    reasonCode: null,
    decision: null,
    nodeId: null,
    parentNodeId: null,
    depth: null,
    tokenId: null,
    tokenBytes: null,
    scope: null,
    revokedAtSeq: null,
    decisions: [],
    decisionCount: 0,
    allowCount: 0,
    denyCount: 0,
    fnCount: 0,
    lastDecisionSeq: null,
    system: null,
    suite: null,
    seed: null,
    attackClass: null,
    defenseCap: null,
  };
}

function tokenEdgeLabel(token: TokenEventInfo, kind: "issue" | "delegate"): string {
  const resource = token.scope?.resource || "scope";
  const prefix = kind === "issue" ? "root" : "delegated";
  return `${prefix} · ${resource} · ${formatBytes(token.tokenBytes)}`;
}

function invokeEdgeLabel(invoke: InvokeInfo | undefined, decision: DecisionInfo): string {
  if (invoke && invoke.action && invoke.resource) {
    return `invoke ${invoke.action} ${invoke.resource}`;
  }
  return `invoke · ${decision.requestId ?? "request"}`;
}

interface AttackMeta {
  classId: string;
  defenseCap: string | null;
  attemptId: string | null;
  chainLinkIds: string[];
}

/**
 * Build a deterministic graph snapshot from a revealed prefix of events.
 * Events must be the user-visible slice (already filtered by run lens or not);
 * the lens is also applied here defensively.
 */
export function buildLiveGraph(events: readonly SimEvent[], lens: RunLens | null = null): LiveGraph {
  const nodes = new Map<string, LiveNode>();
  const edges = new Map<string, LiveEdge>();
  const tokenNodeMap: Record<string, string> = {};
  const attackMeta = new Map<string, AttackMeta>();
  const pendingInvokes = new Map<string, InvokeInfo>();
  const decisions: DecisionInfo[] = [];
  let lastDecision: DecisionInfo | null = null;

  const authority = makeAuthorityNode();
  const gateway = makeGatewayNode();
  nodes.set(authority.id, authority);
  nodes.set(gateway.id, gateway);

  const sorted = [...events].sort((a, b) => a.seq - b.seq);

  const resolveLinkId = (rawId: string): string | null => {
    if (nodes.has(linkNodeId(rawId)) && nodes.get(linkNodeId(rawId))?.kind === "link") {
      return rawId;
    }
    return tokenNodeMap[rawId] ?? null;
  };

  const ensureLinkNode = (token: TokenEventInfo, event: SimEvent): LiveNode => {
    const id = linkNodeId(token.nodeId);
    let node = nodes.get(id);
    if (!node) {
      node = {
        id,
        kind: "link",
        label: token.nodeId,
        sublabel: `depth ${token.depth}${token.scope?.resource ? ` · ${token.scope.resource}` : ""}`,
        state: "valid",
        stateSeq: event.seq,
        reasonCode: null,
        decision: null,
        nodeId: token.nodeId,
        parentNodeId: token.parentNodeId,
        depth: token.depth,
        tokenId: token.tokenId,
        tokenBytes: token.tokenBytes,
        scope: token.scope,
        revokedAtSeq: null,
        decisions: [],
        decisionCount: 0,
        allowCount: 0,
        denyCount: 0,
        fnCount: 0,
        lastDecisionSeq: null,
        system: token.system,
        suite: token.suite,
        seed: token.seed,
        attackClass: null,
        defenseCap: null,
      };
      nodes.set(id, node);
    } else {
      node.parentNodeId = node.parentNodeId ?? token.parentNodeId;
      node.tokenId = node.tokenId ?? token.tokenId;
      node.tokenBytes = node.tokenBytes ?? token.tokenBytes;
      node.scope = node.scope ?? token.scope;
      node.depth = node.depth ?? token.depth;
    }
    if (token.tokenId) {
      tokenNodeMap[token.tokenId] = token.nodeId;
    }
    return node;
  };

  const ensureAttackerNode = (attackId: string, meta: AttackMeta | undefined): LiveNode => {
    const id = attackerNodeId(attackId);
    let node = nodes.get(id);
    if (!node) {
      node = {
        id,
        kind: "attacker",
        label: attackId,
        sublabel: meta
          ? `class ${meta.classId}${meta.defenseCap ? ` · defense ${meta.defenseCap}` : ""}`
          : "attacker-controlled",
        state: "attacker",
        stateSeq: -1,
        reasonCode: null,
        decision: null,
        nodeId: null,
        parentNodeId: null,
        depth: null,
        tokenId: null,
        tokenBytes: null,
        scope: null,
        revokedAtSeq: null,
        decisions: [],
        decisionCount: 0,
        allowCount: 0,
        denyCount: 0,
        fnCount: 0,
        lastDecisionSeq: null,
        system: null,
        suite: null,
        seed: null,
        attackClass: meta?.classId ?? null,
        defenseCap: meta?.defenseCap ?? null,
      };
      nodes.set(id, node);
    }
    return node;
  };

  const ensureAttackEdge = (attackId: string, seq: number): LiveEdge => {
    const id = attackEdgeId(attackId);
    let edge = edges.get(id);
    if (!edge) {
      edge = {
        id,
        kind: "attack",
        source: attackerNodeId(attackId),
        target: GATEWAY_NODE_ID,
        label: `attack · ${attackId}`,
        state: "attacker",
        stateSeq: -1,
        reasonCode: null,
        decision: null,
        lastSeq: seq,
        tokenBytes: null,
        nodeId: null,
        parentNodeId: null,
        attackId,
        scope: null,
        arrowKind: "attack",
        decisions: [],
        decisionCount: 0,
        allowCount: 0,
        denyCount: 0,
        lastDecision: null,
      };
      edges.set(id, edge);
    }
    return edge;
  };

  const applyDecisionToNode = (node: LiveNode, decision: DecisionInfo, seq: number): void => {
    const state = stateForDecision(decision);
    if (seq >= node.stateSeq) {
      node.state = state;
      node.stateSeq = seq;
      node.reasonCode = decision.reasonCode;
      node.decision = decision.decision;
    }
    node.decisionCount += 1;
    if (decision.decision === "allow") {
      node.allowCount += 1;
    } else if (decision.decision === "deny") {
      node.denyCount += 1;
    }
    if (decision.outcome === "FN") {
      node.fnCount += 1;
    }
    node.lastDecisionSeq = seq;
    node.decisions.unshift(decision);
    if (node.decisions.length > MAX_ENTITY_DECISIONS) {
      node.decisions.length = MAX_ENTITY_DECISIONS;
    }
  };

  const applyDecisionToEdge = (edge: LiveEdge, decision: DecisionInfo, seq: number): void => {
    const state = stateForDecision(decision);
    if (seq >= edge.stateSeq) {
      edge.state = state;
      edge.stateSeq = seq;
      edge.reasonCode = decision.reasonCode;
      edge.decision = decision.decision;
    }
    edge.lastSeq = Math.max(edge.lastSeq ?? -1, seq);
    edge.decisionCount += 1;
    if (decision.decision === "allow") {
      edge.allowCount += 1;
    } else if (decision.decision === "deny") {
      edge.denyCount += 1;
    }
    edge.lastDecision = decision;
    edge.decisions.unshift(decision);
    if (edge.decisions.length > MAX_ENTITY_DECISIONS) {
      edge.decisions.length = MAX_ENTITY_DECISIONS;
    }
  };

  for (const event of sorted) {
    if (!matchesLens(event, lens)) {
      continue;
    }

    if (event.token && TOKEN_EVENT_TYPES.has(event.type)) {
      const token = event.token;
      const linkNode = ensureLinkNode(token, event);
      if (authority.system === null && token.system) {
        authority.system = token.system;
        authority.sublabel = `Root trust anchor · ${token.system}`;
      }
      const parentId = token.parentNodeId;
      const parentKey = parentId ? linkNodeId(parentId) : null;
      const parentExists = parentKey !== null && nodes.has(parentKey);
      const kind: "issue" | "delegate" = parentExists ? "delegate" : "issue";
      const source = parentExists && parentKey ? parentKey : AUTHORITY_NODE_ID;
      const id = tokenEdgeId(kind, token.nodeId);
      if (!edges.has(id)) {
        edges.set(id, {
          id,
          kind,
          source,
          target: linkNode.id,
          label: tokenEdgeLabel(token, kind),
          state: "valid",
          stateSeq: event.seq,
          reasonCode: null,
          decision: null,
          lastSeq: event.seq,
          tokenBytes: token.tokenBytes,
          nodeId: token.nodeId,
          parentNodeId: parentId,
          attackId: null,
          scope: token.scope,
          arrowKind: "token",
          decisions: [],
          decisionCount: 0,
          allowCount: 0,
          denyCount: 0,
          lastDecision: null,
        });
      }
      continue;
    }

    if (event.invoke) {
      const invoke = event.invoke;
      const requestKey = invoke.requestId ?? `seq-${event.seq}`;
      pendingInvokes.set(requestKey, invoke);
      continue;
    }

    if (event.revoke) {
      const revoke = event.revoke;
      const revokedLinks = new Set<string>();
      for (const rawId of revoke.appliedIds) {
        const linkId = resolveLinkId(rawId);
        if (linkId) {
          revokedLinks.add(linkId);
        }
      }
      for (const linkId of revokedLinks) {
        const node = nodes.get(linkNodeId(linkId));
        if (node && event.seq >= node.stateSeq) {
          node.state = "revoked";
          node.stateSeq = event.seq;
          node.reasonCode = "revoked";
          node.decision = null;
          node.revokedAtSeq = event.seq;
        }
        for (const edge of edges.values()) {
          if (
            (edge.kind === "issue" || edge.kind === "delegate") &&
            edge.nodeId === linkId &&
            event.seq >= edge.stateSeq
          ) {
            edge.state = "revoked";
            edge.stateSeq = event.seq;
            edge.reasonCode = "revoked";
            edge.decision = null;
            edge.lastSeq = event.seq;
          }
        }
      }
      continue;
    }

    if (event.attackAttempt) {
      const attempt = event.attackAttempt;
      const meta: AttackMeta = {
        classId: attempt.classId,
        defenseCap: attempt.requiredDefenseCap,
        attemptId: attempt.attemptId,
        chainLinkIds: attempt.chainLinkIds,
      };
      attackMeta.set(attempt.attackId, meta);
      const attacker = ensureAttackerNode(attempt.attackId, meta);
      attacker.system = attacker.system ?? attempt.system;
      attacker.suite = attacker.suite ?? attempt.suite;
      attacker.seed = attacker.seed ?? attempt.seed;
      const edge = ensureAttackEdge(attempt.attackId, event.seq);
      if (event.seq >= edge.stateSeq) {
        edge.state = "attacker";
        edge.reasonCode = null;
        edge.decision = null;
        edge.stateSeq = event.seq;
        edge.lastSeq = event.seq;
      }
      continue;
    }

    if (event.alert) {
      const alert = event.alert;
      const attackId = alert.attackId ?? "unknown_attack";
      const attacker = ensureAttackerNode(attackId, attackMeta.get(attackId));
      const edge = ensureAttackEdge(attackId, event.seq);
      edge.state = "attacker";
      edge.reasonCode = alert.reasonCode;
      edge.decision = null;
      edge.stateSeq = Math.max(edge.stateSeq, event.seq);
      edge.lastSeq = event.seq;
      attacker.reasonCode = alert.reasonCode;
      attacker.fnCount += 1;
      gateway.fnCount += 1;
      gateway.state = "attacker";
      gateway.stateSeq = Math.max(gateway.stateSeq, event.seq);
      gateway.reasonCode = alert.reasonCode;
      continue;
    }

    if (event.decision) {
      const decision = event.decision;
      decisions.push(decision);
      lastDecision = decision;

      const chainLinks: string[] = [];
      for (const rawId of decision.chainLinkIds) {
        const linkId = resolveLinkId(rawId);
        if (linkId && !chainLinks.includes(linkId)) {
          chainLinks.push(linkId);
        }
      }

      // Gateway aggregates every decision; only a successful attack (FN) flips its state.
      gateway.decisionCount += 1;
      if (decision.decision === "allow") {
        gateway.allowCount += 1;
      } else if (decision.decision === "deny") {
        gateway.denyCount += 1;
      }
      gateway.decision = decision.decision;
      gateway.lastDecisionSeq = event.seq;
      gateway.decisions.unshift(decision);
      if (gateway.decisions.length > MAX_ENTITY_DECISIONS) {
        gateway.decisions.length = MAX_ENTITY_DECISIONS;
      }
      if (decision.outcome === "FN") {
        gateway.fnCount += 1;
        gateway.state = "attacker";
        gateway.stateSeq = event.seq;
        gateway.reasonCode = decision.reasonCode;
      }
      gateway.system = gateway.system ?? decision.system;
      gateway.suite = gateway.suite ?? decision.suite;
      gateway.seed = gateway.seed ?? decision.seed;

      if (decision.attackId) {
        const meta = attackMeta.get(decision.attackId);
        const attackerNode = ensureAttackerNode(decision.attackId, meta);
        attackerNode.system = attackerNode.system ?? decision.system;
        attackerNode.suite = attackerNode.suite ?? decision.suite;
        attackerNode.seed = attackerNode.seed ?? decision.seed;
        attackerNode.reasonCode = decision.reasonCode;
        const attackEdge = ensureAttackEdge(decision.attackId, event.seq);
        applyDecisionToEdge(attackEdge, decision, event.seq);
        // An attacker node is always attacker-controlled; only its stats/decisions change.
        attackerNode.decisionCount += 1;
        if (decision.decision === "allow") {
          attackerNode.allowCount += 1;
        } else if (decision.decision === "deny") {
          attackerNode.denyCount += 1;
        }
        if (decision.outcome === "FN") {
          attackerNode.fnCount += 1;
        }
        attackerNode.lastDecisionSeq = event.seq;
        attackerNode.decisions.unshift(decision);
        if (attackerNode.decisions.length > MAX_ENTITY_DECISIONS) {
          attackerNode.decisions.length = MAX_ENTITY_DECISIONS;
        }
      }

      for (const linkId of chainLinks) {
        const node = nodes.get(linkNodeId(linkId));
        if (node) {
          applyDecisionToNode(node, decision, event.seq);
        }
        const edgeId = tokenEdgeId(
          edges.has(tokenEdgeId("delegate", linkId)) ? "delegate" : "issue",
          linkId,
        );
        const tokenEdge = edges.get(edgeId);
        if (tokenEdge) {
          applyDecisionToEdge(tokenEdge, decision, event.seq);
        }
      }

      const leafId = chainLinks.length > 0 ? chainLinks[chainLinks.length - 1] : null;
      if (leafId) {
        const id = invokeEdgeId(leafId);
        const invoke = decision.requestId ? pendingInvokes.get(decision.requestId) : undefined;
        let edge = edges.get(id);
        if (!edge) {
          edge = {
            id,
            kind: "invoke",
            source: linkNodeId(leafId),
            target: GATEWAY_NODE_ID,
            label: invokeEdgeLabel(invoke, decision),
            state: "valid",
            stateSeq: -1,
            reasonCode: null,
            decision: null,
            lastSeq: event.seq,
            tokenBytes: decision.tokenBytes,
            nodeId: leafId,
            parentNodeId: null,
            attackId: decision.attackId,
            scope: null,
            arrowKind: "invoke",
            decisions: [],
            decisionCount: 0,
            allowCount: 0,
            denyCount: 0,
            lastDecision: null,
          };
          edges.set(id, edge);
        } else if (invoke && edge.label.startsWith("invoke · ")) {
          edge.label = invokeEdgeLabel(invoke, decision);
        }
        applyDecisionToEdge(edge, decision, event.seq);
      }
      continue;
    }
  }

  const revokedNodeIds = [...nodes.values()]
    .filter((node) => node.kind === "link" && node.revokedAtSeq !== null)
    .map((node) => node.nodeId ?? node.id);

  return {
    nodes: [...nodes.values()],
    edges: [...edges.values()],
    decisions,
    lastDecision,
    revokedNodeIds,
    tokenNodeMap,
  };
}

/** Ordering for the accessible list view: authority, links by depth/label, gateway, attackers. */
export function sortedGraphNodes(graph: LiveGraph): LiveNode[] {
  const rank: Record<LiveNodeKind, number> = { authority: 0, link: 1, gateway: 2, attacker: 3 };
  return [...graph.nodes].sort((a, b) => {
    if (rank[a.kind] !== rank[b.kind]) {
      return rank[a.kind] - rank[b.kind];
    }
    if (a.kind === "link" && b.kind === "link") {
      if ((a.depth ?? 0) !== (b.depth ?? 0)) {
        return (a.depth ?? 0) - (b.depth ?? 0);
      }
    }
    return a.label.localeCompare(b.label);
  });
}

export function sortedGraphEdges(graph: LiveGraph): LiveEdge[] {
  const rank: Record<LiveEdgeKind, number> = { issue: 0, delegate: 1, invoke: 2, attack: 3 };
  return [...graph.edges].sort((a, b) => {
    if (rank[a.kind] !== rank[b.kind]) {
      return rank[a.kind] - rank[b.kind];
    }
    return a.id.localeCompare(b.id);
  });
}

/**
 * Stable identity of the graph topology. Used to decide when to re-run dagre layout
 * and refit the viewport; state changes do not alter it.
 */
export function graphTopologyKey(graph: Pick<LiveGraph, "nodes" | "edges">): string {
  const nodeIds = [...graph.nodes].map((node) => node.id).sort();
  const edgeIds = [...graph.edges]
    .map((edge) => `${edge.id}>${edge.source}>${edge.target}`)
    .sort();
  return `${nodeIds.join("|")}::${edgeIds.join("|")}`;
}

export function formatCaveats(caveats: Record<string, unknown>): string {
  const entries = Object.entries(caveats);
  if (entries.length === 0) {
    return "none";
  }
  return entries
    .map(([key, value]) => {
      if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") {
        return `${key}=${String(value)}`;
      }
      return `${key}=${JSON.stringify(value)}`;
    })
    .join(", ");
}

export function describeScopeSummary(scope: ScopeSummary | null): string {
  if (!scope) {
    return "Scope unavailable for this entity.";
  }
  const parts: string[] = [];
  parts.push(`Resource: ${scope.resource || "—"}`);
  parts.push(`Actions: ${scope.actions.length > 0 ? scope.actions.join(", ") : "—"}`);
  parts.push(`Caveats: ${formatCaveats(scope.caveats)}`);
  parts.push(`Expires at: ${scope.expiresAt !== null ? `${scope.expiresAt} s (t_sim)` : "—"}`);
  parts.push(`Max depth: ${scope.maxDepth !== null ? String(scope.maxDepth) : "—"}`);
  return parts.join("\n");
}

/** Resolve a decision's chain to workload link ids using the graph's token map. */
export function describeChainLinks(graph: LiveGraph, rawIds: readonly string[]): string[] {
  return rawIds.map((rawId) => {
    const direct = graph.nodes.find((node) => node.kind === "link" && node.nodeId === rawId);
    if (direct?.nodeId) {
      return direct.nodeId;
    }
    return graph.tokenNodeMap[rawId] ?? rawId;
  });
}
