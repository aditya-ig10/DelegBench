import { expect, test } from "@playwright/test";

/**
 * Live end-to-end checks for the PQC Lab against a real API (no mocks).
 * Requires the FastAPI server and a Vite dev server pointed at it via VITE_API_BASE_URL.
 */
test.describe("PQC Lab against the live API", () => {
  test.beforeEach(async ({ page }) => {
    await page.goto("/pqc");
    await expect(page.getByTestId("pqc-host-banner")).toContainText(
      "Host-measured numbers only; run pqc-bench --profile edge on target hardware and import.",
    );
    await expect(page.getByTestId("suite-card-mldsa44")).toBeVisible();
  });

  test("ML-DSA-44 keygen, sign, browser verify and tamper rejection", async ({ page }) => {
    await page.getByTestId("suite-card-mldsa44").click();
    await expect(page.getByTestId("suite-card-mldsa44")).toHaveAttribute("aria-pressed", "true");

    await page.getByRole("button", { name: "Generate keypair" }).click();
    await expect(page.getByTestId("keygen-summary")).toBeVisible();

    await page.getByRole("button", { name: "Sign payload" }).click();
    const result = page.getByTestId("browser-verify-result");
    await expect(result).toHaveAttribute("data-status", "verified");
    await expect(page.getByTestId("verify-check-pq-0")).toHaveAttribute("data-status", "verified");

    await page.getByTestId("tamper-signature").click();
    await expect(result).toHaveAttribute("data-status", "failed");
    await expect(page.getByTestId("verify-check-pq-0")).toHaveAttribute("data-status", "failed");
    await expect(result).toContainText(/tampered target=signature offset=\d+/);

    await page.getByTestId("tamper-message").click();
    await expect(result).toHaveAttribute("data-status", "failed");
    await expect(result).toContainText(/tampered target=message offset=\d+/);
  });

  test("hybrid downgrade demonstration rejects disabling either half and never claims full verification", async ({
    page,
  }) => {
    const hybridCard = page.getByTestId("suite-card-hybrid-ed25519-mldsa65");
    await hybridCard.click();
    await expect(hybridCard).toHaveAttribute("aria-pressed", "true");

    // The remounted lab resets to an unsigned state; no verification result is shown yet.
    await expect(page.getByTestId("browser-verify-result")).toHaveCount(0);

    await page.getByRole("button", { name: "Generate keypair" }).click();
    await expect(page.getByTestId("keygen-summary")).toBeVisible();
    await page.getByRole("button", { name: "Sign payload" }).click();

    const result = page.getByTestId("browser-verify-result");
    await expect(result).toHaveAttribute("data-status", "incomplete");
    await expect(page.getByTestId("verify-check-classical-0")).toHaveAttribute(
      "data-status",
      "unavailable",
    );
    await expect(page.getByTestId("verify-check-pq-1")).toHaveAttribute("data-status", "verified");
    await expect(result).toContainText("Full hybrid verification is not claimed");

    const disablePq = page.getByTestId("toggle-disable-pq");
    const disableClassical = page.getByTestId("toggle-disable-classical");
    await expect(disablePq).toBeEnabled();
    await expect(disableClassical).toBeEnabled();

    await disablePq.click();
    await expect(result).toHaveAttribute("data-status", "failed");
    await expect(page.getByTestId("verify-check-pq-1")).toHaveAttribute("data-status", "skipped");
    await expect(result).toContainText(/requires both halves/);

    await disablePq.click();
    await expect(result).toHaveAttribute("data-status", "incomplete");

    await disableClassical.click();
    await expect(result).toHaveAttribute("data-status", "failed");
    await expect(page.getByTestId("verify-check-classical-0")).toHaveAttribute(
      "data-status",
      "skipped",
    );
    await expect(page.getByTestId("verify-check-pq-1")).toHaveAttribute("data-status", "verified");

    await disableClassical.click();
    await expect(result).toHaveAttribute("data-status", "incomplete");

    await page.getByTestId("tamper-signature").click();
    await expect(result).toHaveAttribute("data-status", "failed");
    await expect(page.getByTestId("verify-check-pq-1")).toHaveAttribute("data-status", "failed");
  });

  test("KEM seal renders the real byte breakdown from POST /pqc/lab/kem/seal", async ({ page }) => {
    await page.getByRole("button", { name: "Seal envelope", exact: true }).click();

    await expect(page.getByTestId("kem-row-x25519")).toBeVisible();
    await expect(page.getByTestId("kem-row-x25519")).toContainText("32 B");
    await expect(page.getByTestId("kem-row-mlkem")).toContainText("1,088 B");
    await expect(page.getByTestId("kem-row-aead")).toContainText("B");
    await expect(page.getByTestId("kem-row-overhead")).toBeVisible();
    await expect(page.getByTestId("kem-row-total")).toContainText("Sealed blob total");
    await expect(page.getByTestId("kem-row-total")).toContainText("100.0%");
  });

  test("host benchmark renders charts and provenance footers from POST /pqc/benchmark", async ({
    page,
  }) => {
    test.setTimeout(180_000);
    await page.getByRole("button", { name: "Run benchmark" }).first().click();

    await expect(page.getByText("Latest benchmark result")).toBeVisible({ timeout: 150_000 });
    await expect(page.getByText("Suite sizes — pk / sk / sig")).toBeVisible();
    await expect(page.getByText("Suite timings — keygen / sign / verify (p99)")).toBeVisible();
    await expect(page.getByText("Token growth by chain depth")).toBeVisible();

    const frames = page.getByTestId("chart-frame");
    expect(await frames.count()).toBeGreaterThanOrEqual(4);
    const footers = page.getByTestId("data-provenance-footer");
    const footerCount = await footers.count();
    expect(footerCount).toBeGreaterThanOrEqual(4);
    for (let index = 0; index < footerCount; index += 1) {
      await expect(footers.nth(index)).toContainText("POST /pqc/benchmark");
      await expect(footers.nth(index)).toContainText("SIMULATED");
    }
  });
});
