import { expect, test } from "@playwright/test";

test("keyboard navigation covers command palette, shortcuts and sidebar links", async ({
  page,
}) => {
  await page.goto("/");
  await expect(page.getByTestId("top-bar")).toBeVisible();

  // Tab reaches interactive shell controls with a visible focus target.
  await page.keyboard.press("Tab");
  const firstFocusTag = await page.evaluate(() => document.activeElement?.tagName ?? "");
  expect(["A", "BUTTON", "INPUT", "SELECT"]).toContain(firstFocusTag);

  // Command palette opens from the keyboard, filters, navigates and closes.
  await page.keyboard.press("ControlOrMeta+K");
  const palette = page.getByRole("dialog");
  await expect(palette).toBeVisible();
  const search = page.getByRole("combobox", { name: "Command search" });
  await expect(search).toBeFocused();
  await page.keyboard.type("Benchmark Results");
  await expect(page.getByTestId("command-nav-res")).toBeVisible();
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("ArrowUp");
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/results$/);
  await expect(palette).toBeHidden();
  await expect(page.getByRole("heading", { name: "Benchmark results" })).toBeVisible();

  await page.keyboard.press("ControlOrMeta+K");
  await page.keyboard.type("Token Inspector");
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/inspector$/);
  await expect(page.getByTestId("inspect-token-input")).toBeVisible();

  // Escape closes the command palette without navigating.
  await page.keyboard.press("ControlOrMeta+K");
  await expect(palette).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(palette).toBeHidden();

  // Global help shortcut and Escape close.
  await page.keyboard.press("Shift+?");
  await expect(page.getByTestId("shortcuts-help")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByTestId("shortcuts-help")).toBeHidden();

  // Sidebar navigation links activate from the keyboard.
  const pqcLink = page.getByRole("link", { name: /PQC Lab/ });
  await pqcLink.focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/pqc$/);
  await expect(page.getByRole("heading", { name: "PQC Lab" })).toBeVisible();

  // Theme switch is operable with Enter/Space.
  const themeToggle = page.getByTestId("theme-toggle");
  await themeToggle.focus();
  const before = await themeToggle.getAttribute("data-theme");
  await page.keyboard.press("Enter");
  await expect(themeToggle).not.toHaveAttribute("data-theme", before ?? "dark");
});
