import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import { RunsPage } from "@/pages/RunsPage";
import { usePlaybackStore } from "@/stores/playback-store";
import { renderWithProviders } from "@/test/render";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

const runFixture = {
  run_id: "run-2026-001",
  config: {
    systems: ["vdap", "rfc8693"],
    suites: ["ed25519"],
    workload_preset: "quick",
    depth: 4,
    fan_out: 3,
    seed: 7,
    n_seeds: 5,
    narrowing_strategy: "uniform",
    attack_toggles: {
      mode: "all",
      selected: [],
      include_adaptive: false,
      adaptive_budgets: [10, 100, 1000, 10000],
      include_post_freeze: false,
    },
  },
  status: "completed",
  created_at: "2026-12-26T10:00:00Z",
  started_at: "2026-12-26T10:00:01Z",
  finished_at: "2026-12-26T10:00:30Z",
  progress: 1,
  git_commit: "abc1234567890",
  error: null,
  demo_seed: false,
  simulated: true,
};

describe("RunsPage", () => {
  it("shows a loading skeleton while the run index request is pending", () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(() => new Promise(() => {})),
    );
    renderWithProviders(<RunsPage />, { route: "/runs" });
    expect(screen.getByTestId("loading-state")).toBeInTheDocument();
    expect(screen.getByText("Loading run index from the API…")).toBeInTheDocument();
  });

  it("shows an error state with retry when the API is offline", async () => {
    const fetchMock = vi.fn().mockRejectedValue(new TypeError("Failed to fetch"));
    vi.stubGlobal("fetch", fetchMock);
    const user = userEvent.setup();
    renderWithProviders(<RunsPage />, { route: "/runs" });

    expect(await screen.findByTestId("error-state")).toBeInTheDocument();
    expect(screen.getByText("Run index unavailable")).toBeInTheDocument();
    const callsBefore = fetchMock.mock.calls.length;
    await user.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => {
      expect(fetchMock.mock.calls.length).toBeGreaterThan(callsBefore);
    });
  });

  it("shows an empty state with the next action when no runs exist", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(jsonResponse({ runs: [], total: 0 })),
    );
    renderWithProviders(<RunsPage />, { route: "/runs" });
    expect(await screen.findByText("No benchmark runs yet")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Refresh run index" })).toBeInTheDocument();
  });

  it("renders real run records and selects a run", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(jsonResponse({ runs: [runFixture], total: 1 })),
    );
    const user = userEvent.setup();
    renderWithProviders(<RunsPage />, { route: "/runs" });

    expect(await screen.findByText("run-2026-001")).toBeInTheDocument();
    expect(screen.getByText("1 runs")).toBeInTheDocument();
    expect(screen.getByText("completed")).toBeInTheDocument();
    expect(screen.getByText("2026-12-26 10:00:00Z")).toBeInTheDocument();
    expect(screen.getByText("abc1234")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Select" }));
    expect(usePlaybackStore.getState().runId).toBe("run-2026-001");
    expect(screen.getByRole("button", { name: "Selected" })).toHaveAttribute(
      "aria-pressed",
      "true",
    );
  });
});
