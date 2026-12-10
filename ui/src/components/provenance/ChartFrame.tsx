import { useId, type HTMLAttributes, type ReactNode } from "react";

import {
  DataProvenanceFooter,
  type DataProvenanceFooterProps,
} from "@/components/provenance/DataProvenanceFooter";
import type { Provenance } from "@/api/client";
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
  ...rest
}: ChartFrameProps) {
  const titleId = useId();
  return (
    <section
      aria-labelledby={titleId}
      data-testid="chart-frame"
      className={cn(
        "rounded-lg border border-border/80 bg-card text-card-foreground shadow-xs",
        className,
      )}
      {...rest}
    >
      <header className="flex flex-wrap items-start justify-between gap-3 px-5 pt-4 pb-1">
        <div className="min-w-0 space-y-1">
          <h3 id={titleId} className="text-sm font-medium tracking-tight text-foreground">
            {title}
          </h3>
          {description ? (
            <p className="max-w-prose text-xs leading-relaxed text-muted-foreground">
              {description}
            </p>
          ) : null}
        </div>
        {actions ? <div className="flex items-center gap-2">{actions}</div> : null}
      </header>
      <div className={cn("px-5 py-4", contentClassName)}>{children}</div>
      <div className="px-5 pb-4">
        <DataProvenanceFooter {...provenance} />
      </div>
    </section>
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
