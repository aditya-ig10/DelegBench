import { screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { LoadingState } from "@/components/states/LoadingState";
import { EmptyState } from "@/components/states/EmptyState";
import { ErrorState } from "@/components/states/ErrorState";
import { renderWithProviders } from "@/test/render";

describe("state components", () => {
  it("LoadingState exposes a polite status with skeleton rows", () => {
    renderWithProviders(<LoadingState label="Loading run index…" rows={4} />);
    const status = screen.getByTestId("loading-state");
    expect(status).toHaveAttribute("role", "status");
    expect(status).toHaveAttribute("aria-busy", "true");
    expect(screen.getByText("Loading run index…")).toBeInTheDocument();
  });

  it("EmptyState renders a next action", () => {
    renderWithProviders(
      <EmptyState
        title="Nothing here"
        description="Still empty"
        action={<button type="button">Do the next thing</button>}
      />,
    );
    expect(screen.getByTestId("empty-state")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Do the next thing" })).toBeInTheDocument();
    expect(screen.getByText("Still empty")).toBeInTheDocument();
  });

  it("ErrorState reports the error and calls retry", async () => {
    const onRetry = vi.fn();
    const { default: userEvent } = await import("@testing-library/user-event");
    const user = userEvent.setup();
    renderWithProviders(
      <ErrorState title="Could not load" error={new Error("network down")} onRetry={onRetry} />,
    );
    expect(screen.getByTestId("error-state")).toHaveAttribute("role", "alert");
    expect(screen.getByText("network down")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Retry" }));
    expect(onRetry).toHaveBeenCalledTimes(1);
  });
});
