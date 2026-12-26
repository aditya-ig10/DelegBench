import { motion } from "framer-motion";
import { useId, type HTMLAttributes, type ReactNode } from "react";

import type { Provenance } from "@/api/client";
import { EASE_PREMIUM } from "@/components/motion";
import {
  DataProvenanceFooter,
  type DataProvenanceFooterProps,
} from "@/components/provenance/DataProvenanceFooter";
import { cn } from "@/lib/utils";

export interface ChartFrameProps extends Omit<HTMLAttributes<HTMLElement>, "title"> {
  title: string;
  description?: ReactNode;
  provenance: DataProvenanceFooterProps;
  children: ReactNode;
  actions?: ReactNode;
  contentClassName?: string;
}

export function ChartFrame({
  title,
  description,
  provenance,
  children,
  actions,
  className,
  contentClassName,
}: ChartFrameProps) {
  const titleId = useId();
  return (
    <motion.section
      aria-labelledby={titleId}
      data-testid="chart-frame"
      initial={{ opacity: 0, y: 10, filter: "blur(4px)" }}
      animate={{ opacity: 1, y: 0, filter: "blur(0px)" }}
      transition={{ duration: 0.4, ease: EASE_PREMIUM }}
      className={cn(
        "rounded-lg border border-border bg-card text-card-foreground transition-colors duration-200 hover:border-foreground/20",
        className,
      )}
    >
      <header className="flex flex-wrap items-start justify-between gap-3 border-b border-border px-5 py-3.5">
        <div className="min-w-0 space-y-0.5">
          <h3 id={titleId} className="text-sm font-semibold text-foreground">
            {title}
          </h3>
          {description ? (
            <p className="max-w-prose text-xs text-muted-foreground">{description}</p>
          ) : null}
        </div>
        {actions ? <div className="flex items-center gap-1.5">{actions}</div> : null}
      </header>
      <div className={cn("px-5 py-4", contentClassName)}>{children}</div>
      <div className="px-5 pb-3.5">
        <DataProvenanceFooter {...provenance} />
      </div>
    </motion.section>
  );
}

export function provenanceFromContract(
  provenance: Provenance,
  options: { source?: string } = {},
): DataProvenanceFooterProps {
  return {
    runId: provenance.run_id,
    seeds: provenance.seeds,
    n: provenance.n_decisions,
    commit: provenance.git_commit,
    simulated: provenance.simulated,
    demoSeed: provenance.demo_seed,
    generatedAt: provenance.generated_at,
    source: options.source ?? "api",
  };
}
