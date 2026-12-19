import { expect, test } from "@playwright/test";

const NON_NARROWING_TOKEN = JSON.stringify({
  v: 1,
  suite: "ed25519",
  links: [
    {
      index: 0,
      jti: "link-root",
      scope: {
        resource: "org/**",
        actions: ["read"],
        caveats: {},
        max_depth: 2,
        expires_at: 100.0,
      },
    },
    {
      index: 1,
      jti: "link-child",
      parent: "link-root",
      scope: {
        resource: "org/**",
        actions: ["read", "delete"],
        caveats: {},
        max_depth: 2,
        expires_at: 200.0,
      },
    },
  ],
});

test.describe("Attack Lab against the live API", () => {
  test("launches an adaptive attack and publishes the budget curve without reloading", async ({
    page,
  }) => {
    await page.goto("/attacks");
    await expect(page.getByRole("heading", { name: "Attack Lab" })).toBeVisible();

    const launch = page.getByTestId("launch-attack-run");
    await expect(launch).toBeEnabled();
    await expect(page.getByText("Fix the configuration before launching")).toHaveCount(0);
    await launch.click();

    const progress = page.locator("[data-run-status]");
    await expect(progress).toBeVisible();
    await expect(progress).toHaveAttribute("data-run-status", "completed", {
      timeout: 60_000,
    });

    await expect(page.getByTestId("adaptive-curve-card")).toBeVisible();
    await expect(page.getByTestId("adaptive-curve-chart")).toBeVisible();
    await expect(page.getByTestId("adaptive-point-100")).toBeVisible();
    const curveCard = page.getByTestId("adaptive-curve-card");
    await expect(curveCard).toContainText("ed25519");
    await expect(curveCard).toContainText("Published curve points");

    await expect(page.getByTestId("attempt-feed")).toBeVisible();
    await expect(page.locator('[data-testid^="feed-item-"]').first()).toBeVisible({
      timeout: 30_000,
    });

    const runId = await progress.getByText(/^run-/).first().textContent();
    expect(runId?.trim()).toMatch(/^run-/);
  });
});

test.describe("Token Inspector against the live API", () => {
  test("decodes a delegation chain and highlights the failing link", async ({ page }) => {
    await page.goto("/inspector");
    await expect(page.getByRole("heading", { name: "Token Inspector" })).toBeVisible();

    const systemSelect = page.getByTestId("inspect-system-select");
    await expect(systemSelect).toBeVisible();
    await expect(systemSelect).toContainText("vdap");

    await page.getByTestId("inspect-token-input").fill(NON_NARROWING_TOKEN);
    await expect(page.getByTestId("token-encoding-preview")).toContainText("raw JSON");
    await page.getByTestId("inspect-submit").click();

    await expect(page.getByTestId("inspection-submission-meta")).toContainText("vdap");
    await expect(page.getByTestId("token-inspection-view")).toBeVisible();

    const banner = page.getByTestId("inspection-failure-banner");
    await expect(banner).toBeVisible();
    await expect(banner).toContainText("Verification failed at step: attenuation");
    await expect(page.getByTestId("inspection-reason-code")).toHaveText("scope_not_narrower");

    await expect(page.getByTestId("chain-link-0")).toHaveAttribute("data-failing", "false");
    await expect(page.getByTestId("chain-link-1")).toHaveAttribute("data-failing", "true");
    await expect(page.getByTestId("failing-badge-1")).toBeVisible();
    await expect(page.getByTestId("failing-badge-1")).toContainText("failing link");
    await expect(page.getByTestId("failing-badge-0")).toHaveCount(0);
    await expect(page.getByTestId("inspection-provenance")).toContainText(
      "POST /tokens/inspect",
    );
  });
});
