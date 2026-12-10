import { ShieldAlert } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";

export interface DataProvenanceFooterProps {
  runId: string;
  seeds?: number[] | number | null;
  seed?: number | null;
  n?: number | null;
  commit?: string | null;
  simulated?: boolean;
  demoSeed?: boolean;
  generatedAt?: string | null;
  source?: string;
  className?: string;
}

function formatSeeds(seeds: DataProvenanceFooterProps["seeds"]): string | null {
  if (Array.isArray(seeds)) {
    const clean = seeds.filter((seed) => Number.isFinite(seed));
    return clean.length > 0 ? clean.join(", ") : null;
  }
  if (typeof seeds === "number" && Number.isFinite(seeds)) {
    return String(seeds);
  }
  return null;
}

function formatCommit(commit: string | null | undefined): string {
  if (!commit) {
    return "—";
  }
  const trimmed = commit.trim();
  if (trimmed.length === 0) {
    return "—";
  }
  return trimmed.length > 7 ? trimmed.slice(0, 7) : trimmed;
}

function formatGeneratedAt(generatedAt: string | null | undefined): string | null {
  if (!generatedAt) {
    return null;
  }
  const parsed = new Date(generatedAt);
  if (Number.isNaN(parsed.getTime())) {
    return generatedAt;
  }
  return parsed.toISOString().replace("T", " ").replace(/\.\d+Z$/, "Z");
}

interface ProvenanceItemProps {
  label: string;
  value: string;
  mono?: boolean;
  title?: string;
}

function ProvenanceItem({ label, value, mono = false, title }: ProvenanceItemProps) {
  return (
    <div className="inline-flex min-w-0 items-baseline gap-1.5">
      <dt className="font-mono text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
        {label}
      </dt>
      <dd
        className={cn(
          "break-all text-foreground/90",
          mono && "font-mono text-[11px] tabular-nums",
        )}
        title={title}
      >
        {value}
      </dd>
    </div>
  );
}

export function DataProvenanceFooter({
  runId,
  seeds,
  seed,
  n,
  commit,
  simulated = true,
  demoSeed = false,
  generatedAt,
  source,
  className,
}: DataProvenanceFooterProps) {
  const seedText = formatSeeds(seeds ?? seed);
  const generatedText = formatGeneratedAt(generatedAt);
  const nText = typeof n === "number" && Number.isFinite(n) ? n.toLocaleString("en-US") : "—";

  return (
    <footer
      aria-label="Data provenance"
      data-testid="data-provenance-footer"
      className={cn(
        "flex flex-col gap-2 border-t border-border/70 pt-3 text-[11px] leading-relaxed text-muted-foreground",
        className,
      )}
    >
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5">
        <dl className="flex min-w-0 flex-wrap items-center gap-x-4 gap-y-1.5">
          <ProvenanceItem label="run" value={runId} mono />
          <ProvenanceItem label="seed" value={seedText ?? "—"} mono />
          <ProvenanceItem label="n" value={nText} mono />
          <ProvenanceItem
            label="commit"
            value={formatCommit(commit)}
            mono
            title={commit ?? undefined}
          />
          {source ? <ProvenanceItem label="source" value={source} mono /> : null}
          {generatedText ? (
            <ProvenanceItem label="generated" value={generatedText} mono title={generatedAt ?? undefined} />
          ) : null}
        </dl>
        <div className="ml-auto flex flex-wrap items-center gap-1.5">
          {demoSeed ? (
            <Badge
              variant="outline"
              data-testid="provenance-demo-badge"
              className="h-5 border-warn/60 bg-warn/10 px-1.5 font-mono text-[10px] tracking-wider text-foreground"
            >
              DEMO SEED
            </Badge>
          ) : null}
          {simulated ? (
            <Badge
              variant="outline"
              data-testid="provenance-simulated-badge"
              className="h-5 border-border px-1.5 font-mono text-[10px] tracking-wider text-foreground"
            >
              <ShieldAlert className="size-3 text-warn" aria-hidden="true" />
              SIMULATED
            </Badge>
          ) : (
            <Badge
              variant="destructive"
              data-testid="provenance-simulated-badge"
              className="h-5 px-1.5 font-mono text-[10px] tracking-wider"
            >
              <ShieldAlert className="size-3" aria-hidden="true" />
              NOT SIMULATED
            </Badge>
          )}
        </div>
      </div>
      <p className="text-[11px] text-muted-foreground">
        Simulation only — keys live in memory, not production. Figures are rendered from recorded
        run data.
      </p>
    </footer>
  );
}
