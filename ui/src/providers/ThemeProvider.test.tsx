import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import { ThemeToggle } from "@/components/shell/ThemeToggle";
import { ThemeProvider } from "@/providers/ThemeProvider";
import { renderWithProviders } from "@/test/render";

describe("theme", () => {
  it("defaults to dark and persists toggles to localStorage", async () => {
    const user = userEvent.setup();
    renderWithProviders(<ThemeToggle />);

    expect(document.documentElement.classList.contains("dark")).toBe(true);
    expect(screen.getByTestId("theme-toggle")).toHaveAccessibleName(/switch to light theme/i);

    await user.click(screen.getByTestId("theme-toggle"));
    expect(document.documentElement.classList.contains("light")).toBe(true);
    expect(document.documentElement.classList.contains("dark")).toBe(false);
    expect(document.documentElement.dataset.theme).toBe("light");
    expect(window.localStorage.getItem("delegbench.theme")).toBe("light");
    expect(screen.getByTestId("theme-toggle")).toHaveAccessibleName(/switch to dark theme/i);

    await user.click(screen.getByTestId("theme-toggle"));
    expect(document.documentElement.classList.contains("dark")).toBe(true);
    expect(window.localStorage.getItem("delegbench.theme")).toBe("dark");
  });

  it("restores a persisted light theme on mount", () => {
    window.localStorage.setItem("delegbench.theme", "light");
    render(
      <ThemeProvider>
        <ThemeToggle />
      </ThemeProvider>,
    );
    expect(document.documentElement.classList.contains("light")).toBe(true);
    expect(screen.getByTestId("theme-toggle")).toHaveAccessibleName(/switch to dark theme/i);
  });
});
