import { expect, test } from "@playwright/test";

import { API_BASE, escapeRegExp, pickCompletedRun, selectRun } from "./helpers";

test("API outage surfaces actionable error states and no fabricated results", async ({ page }) => {
  await page.route(`${API_BASE}/**`, (route) => route.abort("failed"));

  await page.goto("/runs");
  const runsError = page.getByTestId("error-state");
  await expect(runsError).toContainText("Run index unavailable");
  await expect(runsError).toContainText(/Could not reach the DelegBench API/);
  await expect(runsError.getByRole("button", { name: "Retry" })).toBeVisible();

  await page.goto("/live");
  await expect(page.getByTestId("error-state")).toContainText(
    "Simulation catalog unavailable",
  );
  await expect(page.getByTestId("delegation-graph")).toHaveCount(0);
});

test("failed runs explain the failure on Results and Live without rendering charts", async ({
  page,
  request,
}) => {
  const completed = await pickCompletedRun(request);
  const failedId = "run-20260101T000000Z-failed01";
  const failedRun = {
    ...completed,
    run_id: failedId,
    status: "failed",
    progress: 0.35,
    error: "Simulated harness failure for the UI error-state test.",
    started_at: "2026-01-01T00:00:01Z",
    finished_at: "2026-01-01T00:00:02Z",
  };

  const listPattern = new RegExp(`^${escapeRegExp(API_BASE)}/runs(?:\\?.*)?$`);
  await page.route(listPattern, async (route) => {
    const response = await route.fetch();
    const payload = (await response.json()) as { runs: unknown[]; total: number };
    await route.fulfill({
      response,
      json: {
        runs: [failedRun, ...payload.runs],
        total: payload.total + 1,
      },
    });
  });
  await page.route(
    new RegExp(`^${escapeRegExp(API_BASE)}/runs/${escapeRegExp(failedId)}$`),
    (route) => route.fulfill({ json: failedRun }),
  );
  await page.route(
    new RegExp(`^${escapeRegExp(API_BASE)}/runs/${escapeRegExp(failedId)}/events(?:\\?.*)?$`),
    (route) =>
      route.fulfill({
        status: 200,
        contentType: "text/event-stream",
        body: "",
      }),
  );

  await page.goto("/results");
  await selectRun(page, failedId);
  const resultsError = page.getByTestId("error-state");
  await expect(resultsError).toContainText("This run failed");
  await expect(resultsError).toContainText("Simulated harness failure for the UI error-state test.");
  await expect(page.getByTestId("chart-frame")).toHaveCount(0);
  await expect(page.getByTestId("leaderboard-table")).toHaveCount(0);

  await page.goto("/live");
  await selectRun(page, failedId);
  await expect(page.getByTestId("live-run-status")).toHaveText("failed");
  await expect(page.getByRole("alert").filter({ hasText: "Run failed" })).toContainText(
    "Simulated harness failure for the UI error-state test.",
  );
  await expect(page.locator('[data-testid^="graph-node-link:"]')).toHaveCount(0);
});
