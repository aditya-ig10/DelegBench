import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

import { pickCompletedRun, selectRun } from "./helpers";

const TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"];

async function expectNoSeriousViolations(page: Page, surface: string): Promise<void> {
  const results = await new AxeBuilder({ page }).withTags(TAGS).analyze();
  const blocking = results.violations.filter(
    (violation) => violation.impact === "serious" || violation.impact === "critical",
  );
  expect(
    blocking.map((violation) => ({
      id: violation.id,
      impact: violation.impact,
      help: violation.help,
      nodes: violation.nodes.map((node) => ({
        target: node.target.join(" "),
        summary: node.failureSummary,
      })),
    })),
    `${surface} has serious or critical axe violations`,
  ).toEqual([]);
}

async function toggleTheme(page: Page): Promise<void> {
  const toggle = page.getByTestId("theme-toggle");
  if ((await page.getByRole("dialog").count()) > 0) {
    await toggle.evaluate((element) => (element as HTMLButtonElement).click());
  } else {
    await toggle.click();
  }
  await page.waitForTimeout(300);
}

async function auditThemes(page: Page, surface: string): Promise<void> {
  await expectNoSeriousViolations(page, `${surface} (dark)`);
  await toggleTheme(page);
  await expect(page.locator("html")).toHaveClass(/light/);
  await expectNoSeriousViolations(page, `${surface} (light)`);
  await toggleTheme(page);
  await expect(page.locator("html")).toHaveClass(/dark/);
}

test("key surfaces plus dialogs have no serious or critical axe violations in either theme", async ({
  page,
  request,
}) => {
  const run = await pickCompletedRun(request);

  await page.goto("/");
  await expect(page.getByTestId("top-bar")).toBeVisible();
  await auditThemes(page, "Dashboard");

  await page.goto("/runs");
  await expect(page.getByRole("heading", { name: "Runs & Reproducibility" })).toBeVisible();
  await auditThemes(page, "Runs");

  await page.goto("/results");
  await selectRun(page, run.run_id);
  await expect(page.getByTestId("leaderboard-table")).toBeVisible();
  await auditThemes(page, "Results");

  await page.goto("/live");
  await selectRun(page, run.run_id);
  await expect(page.getByTestId("live-run-status")).toHaveText("completed", {
    timeout: 60_000,
  });
  await expect(page.locator('[data-testid^="graph-node-"]').first()).toBeVisible();
  await auditThemes(page, "Live simulation");

  await page.goto("/pqc");
  await expect(page.getByTestId("suite-card-mldsa44")).toBeVisible();
  await auditThemes(page, "PQC Lab");

  await page.goto("/attacks");
  await expect(page.getByTestId("launch-attack-run")).toBeVisible();
  await auditThemes(page, "Attack Lab");

  await page.goto("/inspector");
  await expect(page.getByTestId("inspect-token-input")).toBeVisible();
  await auditThemes(page, "Token Inspector");

  await page.keyboard.press("ControlOrMeta+K");
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.waitForTimeout(300);
  await auditThemes(page, "Command palette");

  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toBeHidden();
  await page.keyboard.press("Shift+?");
  await expect(page.getByTestId("shortcuts-help")).toBeVisible();
  await page.waitForTimeout(300);
  await auditThemes(page, "Shortcuts dialog");
});
