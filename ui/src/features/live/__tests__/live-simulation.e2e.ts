import { expect, test } from "@playwright/test";

/**
 * Live end-to-end check for N15 against the real FastAPI harness and event stream.
 * Requires the API server and a Vite dev server pointed at it via VITE_API_BASE_URL.
 */
test.describe("Live simulation against the live API", () => {
  test("starts a quick run, reveals allow/deny edges and supports pause, step and scrub", async ({
    page,
  }) => {
    await page.goto("/live");

    await expect(page.getByTestId("open-run-config")).toBeEnabled();
    await page.getByTestId("open-run-config").click();
    await expect(page.getByTestId("start-run-button")).toBeVisible();
    await page.getByTestId("start-run-button").click();

    await expect(page.getByTestId("live-run-id")).toContainText(/run-/);
    await expect(page.getByTestId("live-run-status")).toBeVisible();

    const playButton = page.getByTestId("playback-toggle");
    await expect(playButton).toBeEnabled({ timeout: 60_000 });
    await expect(page.getByTestId("live-run-status")).toHaveText("completed", {
      timeout: 60_000,
    });

    // Events are pinned to the end on arrival, so the completed graph is visible first.
    const nodes = page.locator('[data-testid^="graph-node-"]');
    await expect(nodes.first()).toBeVisible();
    await expect
      .poll(
        async () => {
          const before = await nodes.count();
          await page.waitForTimeout(250);
          return (await nodes.count()) === before ? before : -1;
        },
        { timeout: 15_000 },
      )
      .toBeGreaterThan(2);
    const completedNodeCount = await nodes.count();
    expect(completedNodeCount).toBeGreaterThan(2);

    // Restart and step: initial graph shrinks to the authority and gateway, then events reveal nodes.
    await page.getByTestId("playback-restart").click();
    await expect(page.getByTestId("playback-cursor-text")).toContainText("Before event 1 of");
    const nodeCountBefore = await nodes.count();
    expect(nodeCountBefore).toBe(2);

    await page.getByTestId("playback-step-forward").click();
    await expect(page.getByTestId("playback-cursor-text")).toContainText("Event 1 of");

    await playButton.click();
    await expect(playButton).toHaveAttribute("aria-label", "Pause playback");
    await playButton.click();
    await expect(playButton).toHaveAttribute("aria-label", "Play playback");

    // Scrub to the end of the recorded timeline and confirm nodes appeared.
    const slider = page.getByTestId("playback-scrubber").getByRole("slider");
    await slider.focus();
    await page.keyboard.press("End");
    await expect(page.getByTestId("playback-cursor-text")).toContainText("of");
    await expect(page.getByTestId("playback-cursor-text")).not.toContainText("Before event");
    await expect(nodes).toHaveCount(completedNodeCount);

    const nodeCountAfter = await nodes.count();
    expect(nodeCountAfter).toBeGreaterThan(nodeCountBefore);

    // Restart and jump through denial cursors until both an allowed and a denied edge are revealed.
    await page.getByTestId("playback-restart").click();
    await expect(page.getByTestId("playback-cursor-text")).toContainText("Before event 1 of");
    const allowedPath = page.locator('[data-testid^="graph-edge-path-"][data-state="allowed"]').first();
    const deniedPath = page.locator('[data-testid^="graph-edge-path-"][data-state="denied"]').first();
    const nextDenial = page.getByTestId("playback-next-denial");
    for (let attempt = 0; attempt < 10; attempt += 1) {
      if ((await allowedPath.count()) > 0 && (await deniedPath.count()) > 0) {
        break;
      }
      await nextDenial.click();
    }
    await expect(allowedPath).toBeAttached();
    await expect(deniedPath).toBeAttached();

    const deniedReason = await deniedPath.getAttribute("data-reason");
    expect(deniedReason).toBeTruthy();
    const edgeLabels = page.locator('[data-testid^="graph-edge-"]').filter({
      has: page.locator("span"),
    });
    const deniedLabel = edgeLabels.filter({ hasText: deniedReason ?? "" }).first();
    await expect(deniedLabel).toHaveAttribute("title", new RegExp(`reason ${deniedReason}`));

    const colors = await page.evaluate(() => {
      const allowed = document.querySelector(
        '[data-testid^="graph-edge-path-"][data-state="allowed"]',
      );
      const denied = document.querySelector(
        '[data-testid^="graph-edge-path-"][data-state="denied"]',
      );
      const probe = document.createElement("div");
      document.body.appendChild(probe);
      probe.style.color = "var(--allow)";
      const allow = getComputedStyle(probe).color;
      probe.style.color = "var(--deny)";
      const deny = getComputedStyle(probe).color;
      probe.remove();
      return {
        allow,
        deny,
        allowedStroke: allowed ? getComputedStyle(allowed).stroke : null,
        deniedStroke: denied ? getComputedStyle(denied).stroke : null,
      };
    });
    expect(colors.allowedStroke).toBe(colors.allow);
    expect(colors.deniedStroke).toBe(colors.deny);
    expect(colors.allowedStroke).not.toBe(colors.deniedStroke);

    await page.getByTestId("playback-restart").click();
    await expect(page.getByTestId("playback-cursor-text")).toContainText("Before event 1 of");
  });
});
