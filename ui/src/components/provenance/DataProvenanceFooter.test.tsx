import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { ChartFrame, provenanceFromContract } from "@/components/provenance/ChartFrame";
import { DataProvenanceFooter } from "@/components/provenance/DataProvenanceFooter";

describe("DataProvenanceFooter", () => {
  it("renders run id, seeds, n, short commit and the SIMULATED badge", () => {
    render(
      <DataProvenanceFooter
        runId="run-42"
        seeds={[1, 2, 3]}
        n={1234}
        commit="abc1234567890def"
        generatedAt="2026-12-26T10:00:00Z"
        source="bundle"
      />,
    );

    const footer = screen.getByTestId("data-provenance-footer");
    expect(footer).toHaveAttribute("aria-label", "Data provenance");
    expect(within(footer).getByText("run-42")).toBeInTheDocument();
    expect(within(footer).getByText("1, 2, 3")).toBeInTheDocument();
    expect(within(footer).getByText("1,234")).toBeInTheDocument();
    expect(within(footer).getByText("abc1234")).toHaveAttribute(
      "title",
      "abc1234567890def",
    );
    expect(within(footer).getByText("bundle")).toBeInTheDocument();
    expect(within(footer).getByTestId("provenance-simulated-badge")).toHaveTextContent(
      "SIMULATED",
    );
    expect(within(footer).getByText(/keys live in memory, not production/i)).toBeInTheDocument();
  });

  it("shows em dashes for missing values and badges demo seeds", () => {
    render(<DataProvenanceFooter runId="run-7" demoSeed />);
    const footer = screen.getByTestId("data-provenance-footer");
    expect(within(footer).getAllByText("—").length).toBeGreaterThanOrEqual(3);
    expect(within(footer).getByTestId("provenance-demo-badge")).toHaveTextContent("DEMO SEED");
  });

  it("never hides a non-simulated provenance flag", () => {
    render(<DataProvenanceFooter runId="run-9" simulated={false} n={0} seed={5} />);
    const footer = screen.getByTestId("data-provenance-footer");
    expect(within(footer).getByTestId("provenance-simulated-badge")).toHaveTextContent(
      "NOT SIMULATED",
    );
    expect(within(footer).getByText("5")).toBeInTheDocument();
  });
});

describe("ChartFrame", () => {
  it("wraps chart content and always renders the provenance footer", () => {
    render(
      <ChartFrame
        title="Latency by depth"
        description="p50 and p99 from a recorded bundle"
        provenance={{ runId: "run-1", seeds: [11], n: 500, commit: "deadbeef" }}
      >
        <div data-testid="chart-body">chart goes here</div>
      </ChartFrame>,
    );

    expect(
      screen.getByRole("heading", { level: 3, name: "Latency by depth" }),
    ).toBeInTheDocument();
    expect(screen.getByTestId("chart-body")).toBeInTheDocument();
    const footer = screen.getByTestId("data-provenance-footer");
    expect(within(footer).getByText("run-1")).toBeInTheDocument();
    expect(within(footer).getByText("11")).toBeInTheDocument();
    expect(within(footer).getByText("500")).toBeInTheDocument();
    expect(within(footer).getByText("deadbee")).toBeInTheDocument();
    expect(within(footer).getByTestId("provenance-simulated-badge")).toBeInTheDocument();
  });

  it("maps contract provenance to footer props", () => {
    const props = provenanceFromContract({
      run_id: "run-99",
      seeds: [3, 4],
      n_decisions: 42,
      git_commit: "cafebabe1234",
      demo_seed: true,
      simulated: true,
      generated_at: "2026-12-26T12:34:56Z",
    });
    expect(props).toMatchObject({
      runId: "run-99",
      seeds: [3, 4],
      n: 42,
      commit: "cafebabe1234",
      demoSeed: true,
      simulated: true,
      source: "api",
    });
  });
});
