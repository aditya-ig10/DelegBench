import { CheckCircle2, CircleOff, FlaskConical, Layers3 } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { EmptyState } from "@/components/states/EmptyState";
import { ErrorState } from "@/components/states/ErrorState";
import { LoadingState } from "@/components/states/LoadingState";
import { cn } from "@/lib/utils";

import { formatBytes } from "./format";
import type { PqcSuiteInfo, PqcSuitesResponse } from "./types";

export interface SuitePickerProps {
  data: PqcSuitesResponse | undefined;
  isPending: boolean;
  isError: boolean;
  error: unknown;
  onRetry: () => void;
  selectedSuiteId: string | null;
  onSelect: (suiteId: string) => void;
}

function SuiteCard({
  suite,
  selected,
  onSelect,
}: {
  suite: PqcSuiteInfo;
  selected: boolean;
  onSelect: (suiteId: string) => void;
}) {
  return (
    <button
      type="button"
      aria-pressed={selected}
      data-testid={`suite-card-${suite.suite_id}`}
      onClick={() => onSelect(suite.suite_id)}
      className={cn(
        "group flex h-full flex-col gap-3 rounded-lg border bg-card p-4 text-left transition-[border-color,background-color,box-shadow] duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background motion-reduce:transition-none",
        selected
          ? "border-vdap bg-vdap-muted/25 shadow-xs"
          : "border-border/80 hover:border-border hover:bg-muted/30",
        !suite.available && "opacity-70",
      )}
    >
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0 space-y-0.5">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-sm font-medium tracking-tight text-foreground">
              {suite.name}
            </span>
            {selected ? (
              <CheckCircle2 className="size-3.5 text-vdap" aria-hidden="true" />
            ) : null}
          </div>
          <p className="font-mono text-[11px] text-muted-foreground">{suite.suite_id}</p>
        </div>
        <Badge
          variant="outline"
          className={cn(
            "h-5 shrink-0 px-1.5 font-mono text-[10px]",
            suite.available
              ? "border-allow/50 text-foreground"
              : "border-deny/50 text-foreground",
          )}
        >
          {suite.available ? "available" : "unavailable"}
        </Badge>
      </div>

      <p className="text-xs leading-relaxed text-muted-foreground">{suite.purpose}</p>

      <div className="flex flex-wrap gap-1">
        {suite.pq ? (
          <Badge
            variant="outline"
            className="h-5 border-vdap/50 bg-vdap/10 px-1.5 font-mono text-[10px]"
          >
            PQ
          </Badge>
        ) : null}
        {suite.classical ? (
          <Badge
            variant="outline"
            className="h-5 border-border px-1.5 font-mono text-[10px] text-muted-foreground"
          >
            classical
          </Badge>
        ) : null}
        {suite.hybrid ? (
          <Badge
            variant="outline"
            className="h-5 border-warn/60 bg-warn/10 px-1.5 font-mono text-[10px]"
          >
            hybrid · both required
          </Badge>
        ) : null}
        {!suite.pq && !suite.classical ? (
          <Badge variant="outline" className="h-5 px-1.5 font-mono text-[10px]">
            unknown
          </Badge>
        ) : null}
      </div>

      <div className="flex flex-wrap gap-1">
        {suite.components.map((component) => (
          <span
            key={component}
            className="rounded-sm border border-border/70 bg-muted/40 px-1.5 py-0.5 font-mono text-[10px] text-foreground/90"
          >
            {component}
          </span>
        ))}
      </div>

      <dl className="grid grid-cols-3 gap-2 border-y border-border/60 py-2">
        <div className="space-y-0.5">
          <dt className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">pk</dt>
          <dd className="font-mono text-[11px] tabular-nums text-foreground">
            {formatBytes(suite.pk_bytes)}
          </dd>
        </div>
        <div className="space-y-0.5">
          <dt className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">sk</dt>
          <dd className="font-mono text-[11px] tabular-nums text-foreground">
            {formatBytes(suite.sk_bytes)}
          </dd>
        </div>
        <div className="space-y-0.5">
          <dt className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
            sig
          </dt>
          <dd className="font-mono text-[11px] tabular-nums text-foreground">
            {formatBytes(suite.sig_bytes)}
          </dd>
        </div>
      </dl>

      <div className="space-y-1 text-[11px] leading-relaxed text-muted-foreground">
        {suite.standard && suite.standard.length > 0 ? (
          <p>
            <span className="font-mono text-[10px] uppercase tracking-wider">standard</span>{" "}
            {suite.standard.join(" · ")}
          </p>
        ) : null}
        {suite.security_level ? (
          <p>
            <span className="font-mono text-[10px] uppercase tracking-wider">security</span>{" "}
            {suite.security_level}
          </p>
        ) : null}
        {suite.notes ? <p className="text-muted-foreground">{suite.notes}</p> : null}
      </div>
    </button>
  );
}

export function SuitePicker({
  data,
  isPending,
  isError,
  error,
  onRetry,
  selectedSuiteId,
  onSelect,
}: SuitePickerProps) {
  const suites = data?.suites ?? [];

  return (
    <Card className="gap-0 overflow-hidden border-border/80 py-0">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/70 px-4 py-3">
        <div className="flex items-center gap-2">
          <Layers3 className="size-4 text-muted-foreground" aria-hidden="true" />
          <h2 className="text-sm font-medium tracking-tight">Suite registry</h2>
          {data ? (
            <Badge
              variant="outline"
              className="h-5 border-border px-1.5 font-mono text-[10px] tabular-nums"
            >
              {suites.length} suites
            </Badge>
          ) : null}
        </div>
        <span className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
          GET /pqc/suites
        </span>
      </div>

      {isPending ? (
        <div className="px-4 py-5">
          <LoadingState label="Loading PQC suites from GET /pqc/suites…" rows={3} />
        </div>
      ) : isError ? (
        <div className="px-4 py-5">
          <ErrorState
            title="PQC suites unavailable"
            error={error}
            message="The PQC suite registry could not be loaded from the API. Check that the backend is running and liboqs is available."
            onRetry={onRetry}
          />
        </div>
      ) : !data?.available || suites.length === 0 ? (
        <div className="px-4 py-5">
          <EmptyState
            icon={CircleOff}
            title="No PQC suites available"
            description={
              data && !data.available
                ? `The API reports PQC backend "${data.backend}" is unavailable. ` +
                  "Start the API with liboqs-python (FIPS-standard mechanisms) enabled, then retry."
                : "GET /pqc/suites returned no registered suites. The registry is defined by the PQC backend; nothing is synthesized in the UI."
            }
            hint={
              <>
                Backend:{" "}
                <code className="font-mono text-foreground">{data?.backend ?? "unknown"}</code>
                {data?.liboqs_version ? (
                  <>
                    {" "}
                    · liboqs{" "}
                    <code className="font-mono text-foreground">{data.liboqs_version}</code>
                  </>
                ) : null}
              </>
            }
            action={
              <Button type="button" variant="outline" size="sm" onClick={onRetry}>
                Retry suite registry
              </Button>
            }
          />
        </div>
      ) : (
        <>
          <div className="flex flex-wrap items-center gap-2 border-b border-border/70 bg-muted/20 px-4 py-2.5 text-[11px] text-muted-foreground">
            <span className="font-mono text-[10px] uppercase tracking-wider">backend</span>
            <Badge variant="outline" className="h-5 border-vdap/40 px-1.5 font-mono text-[10px]">
              {data.backend}
            </Badge>
            <span className="font-mono text-[10px] uppercase tracking-wider">liboqs</span>
            <span className="font-mono text-[11px] text-foreground/90">
              {data.liboqs_version ?? "—"}
            </span>
            <span className="ml-auto inline-flex items-center gap-1 font-mono text-[10px] text-muted-foreground">
              <FlaskConical className="size-3" aria-hidden="true" />
              crypto agility as data
            </span>
          </div>
          <div
            role="group"
            aria-label="PQC suite picker"
            className="grid gap-3 p-4 sm:grid-cols-2 xl:grid-cols-3"
          >
            {suites.map((suite) => (
              <SuiteCard
                key={suite.suite_id}
                suite={suite}
                selected={selectedSuiteId === suite.suite_id}
                onSelect={onSelect}
              />
            ))}
          </div>
        </>
      )}
    </Card>
  );
}
