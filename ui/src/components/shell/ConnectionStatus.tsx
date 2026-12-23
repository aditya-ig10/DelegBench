import { Loader2, Wifi, WifiOff } from "lucide-react";

import { useHealthQuery } from "@/api/hooks";
import { cn } from "@/lib/utils";

type ConnectionState = "connected" | "disconnected" | "checking";

export function ConnectionStatus() {
  const healthQuery = useHealthQuery();
  const state: ConnectionState =
    healthQuery.isSuccess && healthQuery.data.status === "ok"
      ? "connected"
      : healthQuery.isError
        ? "disconnected"
        : "checking";

  const label =
    state === "connected" ? "Connected" : state === "disconnected" ? "Disconnected" : "Checking";
  const description =
    state === "connected"
      ? `API connected${healthQuery.data ? ` · v${healthQuery.data.version}` : ""} (simulated)`
      : state === "disconnected"
        ? "API offline. Start it with make dev and click to retry."
        : "Checking API connection";

  const Icon = state === "connected" ? Wifi : state === "disconnected" ? WifiOff : Loader2;

  const ariaLabel = `API ${label.toLowerCase()}`;
  const body = (
    <>
      <span
        aria-hidden="true"
        className={cn(
          "size-1.5 shrink-0 rounded-full",
          state === "connected" && "bg-allow",
          state === "disconnected" && "bg-deny",
          state === "checking" && "animate-pulse bg-muted-foreground",
        )}
      />
      <Icon
        className={cn(
          "size-3.5 shrink-0",
          state === "connected" && "text-allow",
          state === "disconnected" && "text-deny",
          state === "checking" && "animate-spin text-muted-foreground",
        )}
        aria-hidden="true"
      />
      <span className="hidden lg:inline">{label}</span>
    </>
  );
  const baseClass =
    "inline-flex h-8 shrink-0 items-center gap-1.5 rounded-md px-1.5 text-xs text-muted-foreground";

  return (
    <div className="inline-flex h-8 shrink-0 items-center">
      <span className="sr-only" role="status" aria-live="polite">
        {ariaLabel}
      </span>
      {state === "disconnected" ? (
        <button
          type="button"
          onClick={() => void healthQuery.refetch()}
          aria-label={`${ariaLabel}, retry connection`}
          title={description}
          data-testid="connection-status"
          data-state={state}
          className={cn(baseClass, "cursor-pointer hover:bg-accent hover:text-accent-foreground")}
        >
          {body}
        </button>
      ) : (
        <div
          title={description}
          aria-label={ariaLabel}
          data-testid="connection-status"
          data-state={state}
          className={baseClass}
        >
          {body}
        </div>
      )}
    </div>
  );
}
