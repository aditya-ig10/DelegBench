import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import { NAV_ITEMS } from "@/lib/navigation";
import { renderApp } from "@/test/render";

describe("AppShell", () => {
  it("renders navigation, top bar controls and offline states without crashing", async () => {
    renderApp({ route: "/" });

    expect(screen.getByTestId("top-bar")).toBeInTheDocument();
    expect(screen.getByTestId("simulated-badge")).toHaveTextContent("SIMULATED");
    expect(screen.getByTestId("theme-toggle")).toHaveAccessibleName(/switch to light theme/i);
    expect(screen.getByTestId("open-command-palette")).toBeInTheDocument();

    const sidebar = screen.getByTestId("app-sidebar");
    for (const item of NAV_ITEMS) {
      expect(within(sidebar).getByRole("link", { name: new RegExp(item.title) })).toBeInTheDocument();
    }
    expect(within(sidebar).getByRole("link", { name: /Dashboard/ })).toHaveAttribute(
      "aria-current",
      "page",
    );

    await waitFor(() => {
      expect(screen.getByTestId("connection-status")).toHaveAttribute("data-state", "disconnected");
    });
    await waitFor(() => {
      expect(within(screen.getByTestId("run-selector")).getByText("API offline")).toBeInTheDocument();
    });

    expect(screen.getByRole("heading", { level: 1, name: "Dashboard" })).toBeInTheDocument();
    expect(screen.getByTestId("empty-state")).toBeInTheDocument();
    expect(screen.getAllByText(/keys live in memory/i).length).toBeGreaterThan(0);
  });

  it("navigates between surfaces from the sidebar", async () => {
    const user = userEvent.setup();
    renderApp({ route: "/" });

    const sidebar = screen.getByTestId("app-sidebar");
    await user.click(within(sidebar).getByRole("link", { name: /PQC Lab/ }));
    expect(screen.getByRole("heading", { level: 1, name: "PQC Lab" })).toBeInTheDocument();
    expect(within(sidebar).getByRole("link", { name: /PQC Lab/ })).toHaveAttribute(
      "aria-current",
      "page",
    );

    await user.click(within(sidebar).getByRole("link", { name: /Token Inspector/ }));
    expect(
      screen.getByRole("heading", { level: 1, name: "Token Inspector" }),
    ).toBeInTheDocument();
  });

  it("opens the command palette with Ctrl/Cmd+K, filters and navigates", async () => {
    const user = userEvent.setup();
    renderApp({ route: "/" });

    fireEvent.keyDown(window, { key: "k", metaKey: true });
    const dialog = await screen.findByRole("dialog", { name: "Command palette" });
    expect(dialog).toBeInTheDocument();

    const input = within(dialog).getByLabelText("Command search");
    await user.type(input, "Token Inspector");
    const item = await within(dialog).findByTestId("command-nav-tok");
    await user.click(item);

    await waitFor(() => {
      expect(screen.queryByRole("dialog", { name: "Command palette" })).not.toBeInTheDocument();
    });
    expect(
      screen.getByRole("heading", { level: 1, name: "Token Inspector" }),
    ).toBeInTheDocument();
  });

  it("opens the command palette from the header button and toggles the theme action", async () => {
    const user = userEvent.setup();
    renderApp({ route: "/" });

    await user.click(screen.getByTestId("open-command-palette"));
    const dialog = await screen.findByRole("dialog", { name: "Command palette" });
    await user.click(within(dialog).getByTestId("command-toggle-theme"));

    await waitFor(() => {
      expect(document.documentElement.classList.contains("light")).toBe(true);
    });
    expect(window.localStorage.getItem("delegbench.theme")).toBe("light");
  });

  it("opens keyboard shortcuts help with ? and closes with Escape", async () => {
    renderApp({ route: "/" });

    fireEvent.keyDown(window, { key: "?" });
    const dialog = await screen.findByTestId("shortcuts-help");
    expect(within(dialog).getByText("Keyboard shortcuts")).toBeInTheDocument();
    expect(within(dialog).getByText("Open command palette")).toBeInTheDocument();
    expect(within(dialog).getByText("Toggle sidebar")).toBeInTheDocument();

    fireEvent.keyDown(dialog, { key: "Escape" });
    await waitFor(() => {
      expect(screen.queryByTestId("shortcuts-help")).not.toBeInTheDocument();
    });
  });

  it("does not open shortcuts help while typing in an input", async () => {
    const user = userEvent.setup();
    renderApp({ route: "/" });

    await user.click(screen.getByTestId("open-command-palette"));
    const dialog = await screen.findByRole("dialog", { name: "Command palette" });
    const input = within(dialog).getByLabelText("Command search");
    await user.type(input, "?");

    expect(screen.queryByTestId("shortcuts-help")).not.toBeInTheDocument();
  });

  it("renders a 404 empty state for unknown routes", async () => {
    renderApp({ route: "/nope" });
    expect(screen.getByRole("heading", { level: 1, name: "Surface not found" })).toBeInTheDocument();
    expect(screen.getByTestId("empty-state")).toBeInTheDocument();
  });

  it("starts the interactive guide from the command palette and supports Next, Prev and Skip tour", async () => {
    const user = userEvent.setup();
    renderApp({ route: "/" });

    await user.click(screen.getByTestId("open-command-palette"));
    const dialog = await screen.findByRole("dialog", { name: "Command palette" });
    await user.click(within(dialog).getByTestId("command-guide"));

    const guide = await screen.findByTestId("guide-overlay");
    expect(within(guide).getByText(/Step 1 of/)).toBeInTheDocument();
    expect(within(guide).getByTestId("guide-prev")).toBeDisabled();

    await user.click(within(guide).getByTestId("guide-next"));
    expect(await within(guide).findByText(/Step 2 of/)).toBeInTheDocument();
    expect(within(guide).getByTestId("guide-prev")).toBeEnabled();

    await user.click(within(guide).getByTestId("guide-prev"));
    expect(await within(guide).findByText(/Step 1 of/)).toBeInTheDocument();

    await user.click(within(guide).getByTestId("guide-skip"));
    await waitFor(() => {
      expect(screen.queryByTestId("guide-overlay")).not.toBeInTheDocument();
    });
  });

  it("retries the API health check when disconnected status is clicked", async () => {
    const fetchMock = vi.fn().mockRejectedValue(new TypeError("Failed to fetch"));
    vi.stubGlobal("fetch", fetchMock);
    renderApp({ route: "/" });

    await waitFor(() => {
      expect(screen.getByTestId("connection-status")).toHaveAttribute("data-state", "disconnected");
    });
    const callsBefore = fetchMock.mock.calls.length;
    fireEvent.click(screen.getByTestId("connection-status"));
    await waitFor(() => {
      expect(fetchMock.mock.calls.length).toBeGreaterThan(callsBefore);
    });
  });
});
