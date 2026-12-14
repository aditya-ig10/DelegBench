/// <reference types="node" />

import { readFileSync } from "node:fs";

import { expect, test } from "@playwright/test";

const API_BASE = process.env.DELEGBENCH_E2E_API_URL ?? "http://localhost:8010";

const RESULT_TABS = [
  "overview",
  "detection",
  "false-denial",
  "latency",
  "token-size",
  "adaptive",
  "capabilities",
] as const;

test.describe("Results explorer against the live API", () => {
  test("renders a real bundle, provenance footers on every chart, and CSV/JSON exports", async ({
    page,
    request,
  }) => {
    const runsResponse = await request.get(`${API_BASE}/runs?limit=50`);
    expect(runsResponse.ok()).toBe(true);
    const runsPayload = (await runsResponse.json()) as {
      runs: Array<{
        run_id: string;
        status: string;
        config: { systems: string[]; attack_toggles?: { include_adaptive?: boolean } };
      }>;
    };
    const completed = runsPayload.runs.filter(
      (run) => run.status === "completed" && run.config.systems.length > 0,
    );
    expect(completed.length).toBeGreaterThan(0);
    const adaptive = completed.filter(
      (run) => run.config.attack_toggles?.include_adaptive === true,
    );
    expect(adaptive.length).toBeGreaterThan(0);
    const selectedRun =
      adaptive.sort(
        (left, right) => right.config.systems.length - left.config.systems.length,
      )[0]!;

    await page.goto("/results");
    await expect(page.getByRole("heading", { name: "Benchmark results" })).toBeVisible();

    const runTrigger = page.getByTestId("run-selector").getByRole("combobox");
    await expect(runTrigger).toBeEnabled();
    await runTrigger.click();
    await page
      .getByRole("option")
      .filter({ hasText: selectedRun.run_id })
      .click();

    const status = page.getByTestId("results-run-status");
    await expect(status).toHaveText("completed");
    const meta = page.getByTestId("results-meta");
    await expect(meta).toContainText(selectedRun.run_id);
    await expect(page.getByTestId("leaderboard-table")).toBeVisible();
    await expect(page.getByTestId("leaderboard-row-vdap")).toBeVisible();

    for (const tab of RESULT_TABS) {
      await page.getByTestId(`results-tab-${tab}`).click();
      const panel = page.locator('[role="tabpanel"][data-state="active"]');
      await expect(panel).toBeVisible();
      const footers = panel.getByTestId("data-provenance-footer");
      await expect(footers.first()).toBeVisible();
      await expect(footers.first()).toContainText(selectedRun.run_id);
      await expect(footers.first()).toContainText("SIMULATED");
      await expect(footers.first()).toContainText("Simulation only");

      const frames = panel.getByTestId("chart-frame");
      const frameCount = await frames.count();
      if (tab !== "overview") {
        expect(frameCount).toBeGreaterThan(0);
        await expect(frames.first()).toBeVisible();
      }
      const footerCount = await footers.count();
      expect(footerCount).toBeGreaterThanOrEqual(frameCount);
    }

    await page.getByTestId("results-tab-adaptive").click();
    await expect(page.getByTestId("adaptive-curve-chart")).toBeVisible();
    await expect(
      page
        .locator('[role="tabpanel"][data-state="active"]')
        .getByTestId("data-provenance-footer")
        .first(),
    ).toBeVisible();

    const [csvDownload] = await Promise.all([
      page.waitForEvent("download"),
      page.getByTestId("export-csv").click(),
    ]);
    expect(csvDownload.suggestedFilename()).toBe(`delegbench-${selectedRun.run_id}-results.csv`);
    const csvPath = await csvDownload.path();
    expect(csvPath).not.toBeNull();
    const csvText = readFileSync(csvPath!, "utf8");
    const csvLines = csvText.trim().split("\n");
    expect(csvLines[0]).toContain("run_id,system,version,reimplementation");
    expect(csvLines[0]).toContain("provenance_seeds,seed_scope");
    expect(csvLines).toHaveLength(selectedRun.config.systems.length + 1);
    expect(csvText).toContain(selectedRun.run_id);

    const [jsonDownload] = await Promise.all([
      page.waitForEvent("download"),
      page.getByTestId("export-json").click(),
    ]);
    expect(jsonDownload.suggestedFilename()).toBe(`delegbench-${selectedRun.run_id}-results.json`);
    const jsonPath = await jsonDownload.path();
    expect(jsonPath).not.toBeNull();
    const payload = JSON.parse(readFileSync(jsonPath!, "utf8")) as {
      format: string;
      run_id: string;
      seed_scope: { isSubset: boolean; derivedFromDecisions: boolean };
      systems: Array<{ system: string }>;
      provenance: { run_id: string; simulated: boolean };
    };
    expect(payload.format).toBe("delegbench.results.export.v1");
    expect(payload.run_id).toBe(selectedRun.run_id);
    expect(payload.provenance).toMatchObject({
      run_id: selectedRun.run_id,
      simulated: true,
    });
    expect(payload.seed_scope).toMatchObject({
      isSubset: false,
      derivedFromDecisions: false,
    });
    expect(payload.systems.map((system) => system.system).sort()).toEqual(
      [...selectedRun.config.systems].sort(),
    );
  });
});
