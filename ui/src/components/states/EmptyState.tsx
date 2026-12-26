import { motion } from "framer-motion";
import { Inbox, type LucideIcon } from "lucide-react";
import type { ReactNode } from "react";

import { EASE_PREMIUM } from "@/components/motion";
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
    <motion.section
      data-testid="empty-state"
      initial={{ opacity: 0, y: 10, filter: "blur(4px)" }}
      animate={{ opacity: 1, y: 0, filter: "blur(0px)" }}
      transition={{ duration: 0.42, ease: EASE_PREMIUM }}
      className={cn(
        "flex flex-col gap-3 rounded-lg border border-dashed border-border bg-card/50 px-6 py-7",
        className,
      )}
    >
      <div className="flex items-start gap-3">
        <motion.span
          initial={{ scale: 0.85, opacity: 0 }}
          animate={{ scale: 1, opacity: 1 }}
          transition={{ duration: 0.36, delay: 0.08, ease: EASE_PREMIUM }}
          className="mt-0.5 inline-flex shrink-0"
          aria-hidden="true"
        >
          <Icon className="size-5 text-primary" />
        </motion.span>
        <div className="min-w-0 space-y-1">
          <h3 className="font-display text-lg font-semibold text-foreground">{title}</h3>
          {description ? (
            <div className="max-w-prose text-sm text-muted-foreground">{description}</div>
          ) : null}
        </div>
      </div>
      {hint ? <div className="pl-8 text-xs text-muted-foreground">{hint}</div> : null}
      {action ? <div className="flex flex-wrap items-center gap-2 pl-8 pt-1">{action}</div> : null}
    </motion.section>
  );
}
