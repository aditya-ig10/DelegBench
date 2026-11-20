import { RotateCw, TriangleAlert } from "lucide-react";

import { getErrorMessage } from "@/api/client";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

export interface ErrorStateProps {
  title?: string;
  error?: unknown;
  message?: string;
  onRetry?: () => void;
  retryLabel?: string;
  className?: string;
}

export function ErrorState({
  title = "Could not load data",
  error,
  message,
  onRetry,
  retryLabel = "Retry",
  className,
}: ErrorStateProps) {
  const detail = message ?? (error !== undefined ? getErrorMessage(error) : undefined);
  return (
    <Alert
      variant="destructive"
      role="alert"
      data-testid="error-state"
      className={cn("border-destructive/45 bg-destructive/5", className)}
    >
      <TriangleAlert className="size-4" aria-hidden="true" />
      <AlertTitle>{title}</AlertTitle>
      <AlertDescription>
        <p className="text-sm">{detail ?? "Something went wrong."}</p>
        {onRetry ? (
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={onRetry}
            className="mt-2 h-7 bg-background/60"
          >
            <RotateCw className="size-3.5" aria-hidden="true" />
            {retryLabel}
          </Button>
        ) : null}
      </AlertDescription>
    </Alert>
  );
}
