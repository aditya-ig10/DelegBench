import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { TooltipProvider } from "@/components/ui/tooltip";
import { describe, expect, it, vi } from "vitest";

import { parseEvent } from "../event-model";
import { buildLiveGraph } from "../graph-model";
import { DelegationGraph } from "../components/DelegationGraph";
import { PlaybackControls } from "../components/PlaybackControls";
import { RunConfigDrawer, type RunConfigCatalog } from "../components/RunConfigDrawer";
import { defaultFormDraft } from "../run-config";
import type { LiveRunFormDraft } from "../run-config";
import { usePlaybackStore } from "@/stores/playback-store";
import type { SimEvent } from "../types";

let seq = 0;

function makeEvent(type: string, payload: Record<string, unknown>): SimEvent {
  const parsed = parseEvent({
    run_id: "run-live-test",
    seq,
    t_sim: seq * 0.5,
    t_wall_ns: seq,
    type,
    actor: "gateway",
    payload,
  });
  seq += 1;
  if (!parsed) {
    throw new Error(`bad fixture: ${type}`);
  }
  return parsed;
}

function scenario(): SimEvent[] {
  seq = 0;
  return [
    makeEvent("run_started", {
      run_id: "run-live-test",
      systems: ["vdap"],
      suites: ["ed25519"],
      seeds: [7],
    }),
    makeEvent("token_issued", {
      system: "vdap",
      suite: "ed25519",
      seed: 7,
      node_id: "agent-root",
      parent_node_id: null,
      depth: 0,
      token_id: "tok-root",
      token_bytes: 512,
      scope: {
        resource: "org/**",
        actions: ["read", "write"],
        caveats: { max_amount: 500 },
        expires_at: 3600,
        max_depth: 4,
      },
    }),
    makeEvent("delegated", {
      system: "vdap",
      suite: "ed25519",
      seed: 7,
      node_id: "agent-child",
      parent_node_id: "agent-root",
      depth: 1,
      token_id: "tok-child",
      token_bytes: 768,
      scope: {
        resource: "org/docs/**",
        actions: ["read"],
        caveats: { max_amount: 200 },
        expires_at: 1800,
        max_depth: 4,
      },
    }),
    makeEvent("delegated", {
      system: "vdap",
      suite: "ed25519",
      seed: 7,
      node_id: "agent-other",
      parent_node_id: "agent-root",
      depth: 1,
      token_id: "tok-other",
      token_bytes: 640,
      scope: {
        resource: "org/docs/**",
        actions: ["read"],
        caveats: { max_amount: 100 },
        expires_at: 1800,
        max_depth: 4,
      },
    }),
    makeEvent("invoke", {
      system: "vdap",
      suite: "ed25519",
      seed: 7,
      request_id: "req-allow",
      resource: "org/docs/a",
      action: "read",
      workload_case: "exact_boundary_scope",
    }),
    makeEvent("decision", {
      system: "vdap",
      suite: "ed25519",
      seed: 7,
      request_id: "req-allow",
      decision: "allow",
      reason_code: "allowed",
      oracle_label: "authorized",
      outcome: "TN",
      attack_id: null,
      workload_case: "exact_boundary_scope",
      chain_depth: 1,
      chain_link_ids: ["tok-root", "tok-other"],
      latency_ns: 4200,
      token_bytes: 768,
      budget_queries: null,
      strategy: null,
    }),
    makeEvent("invoke", {
      system: "vdap",
      suite: "ed25519",
      seed: 7,
      request_id: "req-deny",
      resource: "org/admin/secret",
      action: "write",
      workload_case: "exact_boundary_scope",
    }),
    makeEvent("decision", {
      system: "vdap",
      suite: "ed25519",
      seed: 7,
      request_id: "req-deny",
      decision: "deny",
      reason_code: "out_of_scope",
      oracle_label: "unauthorized",
      outcome: "TP",
      attack_id: "scope_widening_001",
      workload_case: "exact_boundary_scope",
      chain_depth: 1,
      chain_link_ids: ["tok-root", "tok-child"],
      latency_ns: 5100,
      token_bytes: 768,
      budget_queries: null,
      strategy: null,
    }),
  ];
}

describe("DelegationGraph", () => {
  it("renders nodes and edges with allow/deny states and reason codes in accessible list view", () => {
    const events = scenario();
    const graph = buildLiveGraph(events);
    const onSelectNode = vi.fn();
    const onSelectEdge = vi.fn();
    render(
      <DelegationGraph
        graph={graph}
        selectedNodeId={null}
        selectedEdgeId={null}
        onSelectNode={onSelectNode}
        onSelectEdge={onSelectEdge}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: /accessible list view/i }));
    const list = screen.getByTestId("graph-list-view");
    expect(within(list).getAllByText(/Root authority/).length).toBeGreaterThan(0);
    expect(within(list).getAllByText(/agent-child/).length).toBeGreaterThan(0);
    expect(within(list).getAllByText(/out_of_scope/).length).toBeGreaterThan(0);
    expect(within(list).getAllByText(/Denied/).length).toBeGreaterThan(0);
    expect(within(list).getAllByText(/Allowed/).length).toBeGreaterThan(0);

    const nodeButton = within(list).getAllByRole("button", { name: /agent-child/ })[0];
    if (!nodeButton) {
      throw new Error("missing agent-child list button");
    }
    fireEvent.click(nodeButton);
    expect(onSelectNode).toHaveBeenCalled();
  });

  it("shows an empty hint when the graph has no nodes", () => {
    const graph = { ...buildLiveGraph([]), nodes: [], edges: [] };
    render(
      <DelegationGraph
        graph={graph}
        selectedNodeId={null}
        selectedEdgeId={null}
        onSelectNode={() => undefined}
        onSelectEdge={() => undefined}
        emptyHint="Waiting for harness events"
      />,
    );
    expect(screen.getByTestId("graph-empty")).toHaveTextContent("Waiting for harness events");
  });
});

function renderPlayback(events: SimEvent[]) {
  const options = { systems: ["vdap"], suites: ["ed25519"], seeds: [7] };
  const lens = { system: "vdap", suite: "ed25519", seed: 7 };
  render(
    <TooltipProvider>
      <PlaybackControls
      events={events}
      lensOptions={options}
      lens={lens}
      onLensChange={() => undefined}
      compareEnabled={false}
      onCompareEnabledChange={() => undefined}
      compareRunId={null}
      compareCandidates={[]}
      onCompareRunChange={() => undefined}
        totalRawEvents={events.length}
      />
    </TooltipProvider>,
  );
  usePlaybackStore.setState({ eventCount: events.length, cursor: 0 });
}

describe("PlaybackControls", () => {
  it("steps, pauses and jumps to the next denial cursor", () => {
    const events = scenario();
    renderPlayback(events);
    const store = usePlaybackStore.getState();

    fireEvent.click(screen.getByTestId("playback-step-forward"));
    expect(usePlaybackStore.getState().cursor).toBe(1);

    fireEvent.click(screen.getByTestId("playback-next-denial"));
    expect(usePlaybackStore.getState().cursor).toBe(events.length);
    expect(screen.getByTestId("playback-cursor-text")).toHaveTextContent(
      `Event ${events.length} of ${events.length}`,
    );

    act(() => {
      fireEvent.click(screen.getByTestId("playback-toggle"));
    });
    expect(usePlaybackStore.getState().playing).toBe(true);
    act(() => {
      fireEvent.click(screen.getByTestId("playback-toggle"));
    });
    expect(usePlaybackStore.getState().playing).toBe(false);

    fireEvent.click(screen.getByTestId("playback-restart"));
    expect(usePlaybackStore.getState().cursor).toBe(0);
    expect(store.eventCount).toBe(events.length);
  });

  it("starts from the beginning when Play is pressed at the end", () => {
    const events = scenario();
    renderPlayback(events);
    act(() => {
      usePlaybackStore.setState({ cursor: events.length });
    });
    fireEvent.click(screen.getByTestId("playback-toggle"));
    expect(usePlaybackStore.getState().cursor).toBe(0);
    expect(usePlaybackStore.getState().playing).toBe(true);
  });
});

const CATALOG: RunConfigCatalog = {
  systems: [
    { name: "vdap", version: "1.0.0", reimplementation: false, reference: true },
    { name: "macaroon", version: "0.1.0", reimplementation: false, reference: false },
  ],
  suites: ["ed25519", "mldsa65"],
  attacks: [
    {
      id: "scope_widening_001",
      class_id: "scope_widening",
      class_number: 1,
      description: "Widen scope",
      required_defense_cap: "attenuation",
    },
  ],
};

function renderDrawer(onCreated: () => void) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const draft: LiveRunFormDraft = defaultFormDraft({
    systems: ["vdap", "macaroon"],
    suites: ["ed25519", "mldsa65"],
  });
  render(
    <QueryClientProvider client={client}>
      <RunConfigDrawer
        open
        onOpenChange={() => undefined}
        catalog={CATALOG}
        defaultDraft={draft}
        onCreated={onCreated}
      />
    </QueryClientProvider>,
  );
}

describe("RunConfigDrawer", () => {
  it("validates that at least one system is selected before calling the API", () => {
    const onCreated = vi.fn();
    renderDrawer(onCreated);
    const vdap = screen.getByRole("checkbox", { name: "Include vdap" });
    fireEvent.click(vdap);
    fireEvent.click(screen.getByTestId("start-run-button"));
    expect(screen.getByText(/Select at least one protocol system/i)).toBeInTheDocument();
    expect(onCreated).not.toHaveBeenCalled();
  });

  it("posts a validated RunConfig and reports the created run", async () => {
    const onCreated = vi.fn();
    const run = {
      run_id: "run-created",
      config: {
        systems: ["vdap"],
        suites: ["ed25519"],
        workload_preset: "quick",
        depth: 2,
        fan_out: 2,
        seed: 0,
        n_seeds: 1,
        narrowing_strategy: "uniform",
        attack_toggles: {
          mode: "none",
          selected: [],
          include_adaptive: false,
          adaptive_budgets: [],
          include_post_freeze: false,
        },
      },
      created_at: "2026-01-01T00:00:00Z",
      demo_seed: false,
      progress: 0,
      simulated: true,
      status: "queued",
    };
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify(run), {
        status: 200,
        headers: { "content-type": "application/json" },
      }),
    );
    vi.stubGlobal("fetch", fetchMock);
    renderDrawer(onCreated);
    fireEvent.click(screen.getByTestId("start-run-button"));
    await waitFor(() => expect(onCreated).toHaveBeenCalled());
    expect(String(fetchMock.mock.calls[0]?.[0])).toContain("/runs");
    const body = JSON.parse(String((fetchMock.mock.calls[0]?.[1] as RequestInit).body));
    expect(body.systems).toEqual(["vdap"]);
    expect(body.suites).toEqual(["ed25519"]);
  });
});
