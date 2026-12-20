import { expect, test } from "@playwright/test";

import { pickCompletedRun, selectRun } from "./helpers";

const VIEWPORTS = [
  { width: 375, height: 812 },
  { width: 768, height: 1024 },
  { width: 1440, height: 900 },
] as const;

const THEMES = ["light", "dark"] as const;

for (const theme of THEMES) {
  for (const viewport of VIEWPORTS) {
    test(`visual baselines at ${viewport.width}px in ${theme} theme`, async ({
      page,
      request,
    }) => {
      const run = await pickCompletedRun(request);
      await page.addInitScript((selectedTheme) => {
        window.localStorage.setItem("delegbench.theme", selectedTheme);
      }, theme);
      await page.setViewportSize({ width: viewport.width, height: viewport.height });

      await page.goto("/results");
      await selectRun(page, run.run_id);
      await expect(page.getByTestId("leaderboard-table")).toBeVisible();
      await expect(page.getByTestId("results-meta")).toContainText(run.run_id);
      const resultMasks = [page.getByTestId("results-meta")];
      for (const footer of await page.locator('[data-testid="data-provenance-footer"]').all()) {
        resultMasks.push(footer);
      }
      await page.waitForTimeout(400);
      await expect(page).toHaveScreenshot(`results-${viewport.width}-${theme}.png`, {
        animations: "disabled",
        caret: "hide",
        mask: resultMasks,
      });

      await page.goto("/live");
      await selectRun(page, run.run_id);
      await expect(page.getByTestId("live-run-status")).toHaveText("completed", {
        timeout: 60_000,
      });
      const nodes = page.locator('[data-testid^="graph-node-"]');
      await expect(nodes.first()).toBeVisible({ timeout: 30_000 });
      await expect(page.getByTestId("graph-empty")).toHaveCount(0);
      await page.waitForTimeout(700);
      await expect(page).toHaveScreenshot(`live-${viewport.width}-${theme}.png`, {
        animations: "disabled",
        caret: "hide",
        mask: [page.getByTestId("live-run-id")],
      });
    });
  }
}
