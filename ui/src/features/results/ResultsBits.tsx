import type { ReactNode } from "react";

import { Badge } from "@/components/ui/badge";
import { formatPercent } from "@/features/results/model";
import { cn } from "@/lib/utils";

const HATCH_BACKGROUND =
  "repeating-linear-gradient(135deg, color-mix(in oklch, var(--muted-foreground) 30%, transparent) 0 2px, transparent 2px 6px)";

export function NaCell({ className, title }: { className?: string; title?: string }) {
  return (
    <span
      data-na="true"
      title={title ?? "Not available (N/A) — never counted as a pass"}
      className={cn(
        "inline-flex items-center justify-center rounded-sm border border-dashed border-border px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-wider text-muted-foreground",
        className,
      )}
      style={{ backgroundImage: HATCH_BACKGROUND }}
    >
      N/A
    </span>
  );
}

export function SystemSwatch({
  color,
  label,
  className,
}: {
  color: string;
  label?: string;
  className?: string;
}) {
  return (
    <span
      aria-hidden={label ? undefined : "true"}
      aria-label={label}
      title={label}
      className={cn("inline-block size-2 shrink-0 rounded-[2px]", className)}
      style={{ backgroundColor: color }}
    />
  );
}

export function ReimplementationBadge() {
  return (
    <Badge
      variant="outline"
      className="h-4 border-warn/60 bg-warn/10 px-1.5 font-mono text-[9px] uppercase tracking-wider text-foreground"
      title="Reimplementation, not the original code"
    >
      reimpl
    </Badge>
  );
}

export function CiWhisker({
  rate,
  low,
  high,
  label,
  className,
}: {
  rate: number | null;
  low: number | null;
  high: number | null;
  label?: string;
  className?: string;
}) {
  if (rate == null) {
    return <NaCell />;
  }
  const clamp = (value: number | null): number | null =>
    value == null || !Number.isFinite(value) ? null : Math.min(1, Math.max(0, value));
  const lowValue = clamp(low);
  const highValue = clamp(high);
  const ariaLabel =
    label ??
    (lowValue != null && highValue != null
      ? `Rate ${formatPercent(rate)}, 95% confidence interval ${formatPercent(lowValue)} to ${formatPercent(highValue)}`
      : `Rate ${formatPercent(rate)}`);
  return (
    <div
      role="img"
      aria-label={ariaLabel}
      title={ariaLabel}
      className={cn("relative h-1.5 w-20 shrink-0 rounded-full bg-muted", className)}
    >
      {lowValue != null && highValue != null ? (
        <span
          className="absolute inset-y-0 rounded-full"
          style={{
            left: `${lowValue * 100}%`,
            width: `${Math.max(0, highValue - lowValue) * 100}%`,
            backgroundColor: "color-mix(in oklch, var(--vdap) 40%, transparent)",
          }}
        />
      ) : null}
      <span
        className="absolute top-1/2 size-2 -translate-x-1/2 -translate-y-1/2 rounded-full border border-background"
        style={{ left: `${rate * 100}%`, backgroundColor: "var(--foreground)" }}
      />
    </div>
  );
}

export function ChartEmpty({ children }: { children: ReactNode }) {
  return (
    <div
      data-testid="chart-empty"
      className="flex min-h-28 items-center justify-center rounded-md border border-dashed border-border bg-muted/20 px-4 py-6 text-center text-xs leading-relaxed text-muted-foreground"
    >
      {children}
    </div>
  );
}
