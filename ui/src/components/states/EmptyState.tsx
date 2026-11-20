import { Inbox, type LucideIcon } from "lucide-react";
import type { ReactNode } from "react";

import { cn } from "@/lib/utils";

export interface EmptyStateProps {
  icon?: LucideIcon;
  title: string;
  description?: ReactNode;
  action?: ReactNode;
  hint?: ReactNode;
  className?: string;
}

export function EmptyState({
  icon: Icon = Inbox,
  title,
  description,
  action,
  hint,
  className,
}: EmptyStateProps) {
  return (
    <section
      data-testid="empty-state"
      className={cn(
        "flex flex-col gap-3 rounded-lg border border-dashed border-border bg-muted/20 px-4 py-5 sm:px-5 sm:py-6",
        className,
      )}
    >
      <div className="flex items-start gap-3">
        <span className="flex size-9 shrink-0 items-center justify-center rounded-md border border-border bg-background text-muted-foreground">
          <Icon className="size-4" aria-hidden="true" />
        </span>
        <div className="min-w-0 space-y-1">
          <h3 className="text-sm font-medium tracking-tight text-foreground">{title}</h3>
          {description ? (
            <div className="max-w-prose text-sm leading-relaxed text-muted-foreground">
              {description}
            </div>
          ) : null}
        </div>
      </div>
      {hint ? (
        <div className="text-xs text-muted-foreground sm:pl-12">{hint}</div>
      ) : null}
      {action ? (
        <div className="flex flex-wrap items-center gap-2 sm:pl-12">{action}</div>
      ) : null}
    </section>
  );
}
