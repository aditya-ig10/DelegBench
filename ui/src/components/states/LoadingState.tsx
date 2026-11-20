import { Loader2 } from "lucide-react";

import { Skeleton } from "@/components/ui/skeleton";
import { cn } from "@/lib/utils";

export interface LoadingStateProps {
  label?: string;
  rows?: number;
  className?: string;
}

export function LoadingState({ label = "Loading…", rows = 3, className }: LoadingStateProps) {
  const safeRows = Math.max(1, Math.min(rows, 12));
  return (
    <div
      role="status"
      aria-live="polite"
      aria-busy="true"
      data-testid="loading-state"
      className={cn("flex w-full flex-col gap-3", className)}
    >
      <div className="flex items-center gap-2 font-mono text-xs text-muted-foreground">
        <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />
        <span>{label}</span>
      </div>
      <div className="flex flex-col gap-2" aria-hidden="true">
        {Array.from({ length: safeRows }).map((_, index) => (
          <Skeleton
            key={index}
            className={cn(
              "h-4 rounded-sm",
              index === 0 ? "w-2/5" : index % 2 === 0 ? "w-3/4" : "w-full",
            )}
          />
        ))}
      </div>
    </div>
  );
}
