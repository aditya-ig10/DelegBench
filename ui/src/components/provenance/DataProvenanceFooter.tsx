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
  title?: string;
}

function ProvenanceItem({ label, value, title }: ProvenanceItemProps) {
  return (
    <div className="inline-flex min-w-0 items-baseline gap-1">
      <dt className="text-[11px] text-muted-foreground">{label}</dt>
      <dd className="break-all font-mono text-[11px] tabular-nums text-foreground" title={title}>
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
        "flex flex-col gap-1.5 border-t border-border pt-2.5 text-[11px] text-muted-foreground",
        className,
      )}
    >
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
        <dl className="flex min-w-0 flex-wrap items-center gap-x-4 gap-y-1">
          <ProvenanceItem label="run" value={runId} />
          <ProvenanceItem label="seed" value={seedText ?? "—"} />
          <ProvenanceItem label="n" value={nText} />
          <ProvenanceItem label="commit" value={formatCommit(commit)} title={commit ?? undefined} />
          {source ? <ProvenanceItem label="source" value={source} /> : null}
          {generatedText ? (
            <ProvenanceItem label="generated" value={generatedText} title={generatedAt ?? undefined} />
          ) : null}
        </dl>
        <div className="ml-auto flex flex-wrap items-center gap-1.5">
          {demoSeed ? (
            <Badge
              variant="outline"
              data-testid="provenance-demo-badge"
              className="h-5 rounded-md border-warn/50 px-1.5 font-mono text-[10px] tracking-wider text-foreground"
            >
              DEMO SEED
            </Badge>
          ) : null}
          {simulated ? (
            <Badge
              variant="outline"
              data-testid="provenance-simulated-badge"
              className="h-5 gap-1 rounded-md border-border px-1.5 font-mono text-[10px] tracking-wider text-muted-foreground"
            >
              <span className="size-1.5 rounded-full bg-warn" aria-hidden="true" />
              SIMULATED
            </Badge>
          ) : (
            <Badge
              variant="destructive"
              data-testid="provenance-simulated-badge"
              className="h-5 rounded-md px-1.5 font-mono text-[10px] tracking-wider"
            >
              NOT SIMULATED
            </Badge>
          )}
        </div>
      </div>
      <p className="text-[11px] text-muted-foreground">
        Simulation only, keys live in memory, not production.
      </p>
    </footer>
  );
}
