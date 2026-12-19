import {
  AlertTriangle,
  CheckCircle2,
  CircleHelp,
  GitBranch,
  ScanSearch,
  ShieldAlert,
  ShieldQuestion,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { EmptyState } from "@/components/states/EmptyState";
import { cn } from "@/lib/utils";

import { summarizeChain, buildExpiryTimeline } from "../chain-model";
import { formatByteSize } from "../format";
import type { ChainMonotonicStatus, InspectionResult } from "../types";
import { ChainLinkCard } from "./ChainLinkCard";
import { ExpiryTimeline } from "./ExpiryTimeline";
import { GenericInspectionView } from "./GenericInspectionView";

export interface TokenInspectionViewProps {
  inspection: InspectionResult;
}

const MONOTONIC_META: Record<
  ChainMonotonicStatus,
  { label: string; icon: LucideIcon; className: string; iconClassName: string }
> = {
  monotonic: {
    label: "monotonic",
    icon: CheckCircle2,
    className: "border-allow/50 bg-allow/10 text-foreground",
    iconClassName: "text-allow",
  },
  "non-monotonic": {
    label: "non-monotonic",
    icon: AlertTriangle,
    className: "border-deny/60 bg-deny/10 text-foreground",
    iconClassName: "text-deny",
  },
  "not-reported": {
    label: "not reported",
    icon: CircleHelp,
    className: "border-border bg-muted/30 text-muted-foreground",
    iconClassName: "text-muted-foreground",
  },
};

export function TokenInspectionView({ inspection }: TokenInspectionViewProps) {
  const summary = summarizeChain(inspection);
  const timeline = buildExpiryTimeline(inspection);
  const signatureInvalidIndices = summary.links
    .filter((link) => link.signature_valid === false)
    .map((link) => link.index);
  const failingIndices = new Set<number>([
    ...summary.failingLinkIndices,
    ...signatureInvalidIndices,
  ]);
  const hasReportedFailure = Boolean(
    summary.failingStep || summary.reasonCode || summary.failingLinkIndices.length > 0,
  );
  const hasAnyFailureSignal = hasReportedFailure || signatureInvalidIndices.length > 0;
  const monotonic = MONOTONIC_META[summary.monotonic];
  const MonotonicIcon = monotonic.icon;

  return (
    <div className="space-y-4" data-testid="token-inspection-view">
      {hasReportedFailure ? (
        <Alert
          variant="destructive"
          data-testid="inspection-failure-banner"
          className="border-deny/60 bg-deny/5"
        >
          <ShieldAlert className="size-4" aria-hidden="true" />
          <AlertTitle>
            {summary.failingStep
              ? `Verification failed at step: ${summary.failingStep}`
              : "Verification failure reported"}
          </AlertTitle>
          <AlertDescription className="space-y-1.5">
            {summary.reasonCode ? (
              <p className="flex flex-wrap items-center gap-1.5 text-sm">
                <span>reason code</span>
                <Badge
                  variant="outline"
                  className="border-deny/60 bg-deny/10 font-mono text-[11px] text-foreground"
                  data-testid="inspection-reason-code"
                >
                  {summary.reasonCode}
                </Badge>
              </p>
            ) : (
              <p className="text-sm">No top-level reason_code was reported.</p>
            )}
            <p className="text-xs leading-relaxed">
              {summary.failingLinkIndices.length > 0
                ? `Failing links reported below: ${summary.failingLinkIndices.map((index) => `Link ${index}`).join(", ")}.`
                : "No per-link failing reason code was returned; only the global failing step/reason is available."}
            </p>
          </AlertDescription>
        </Alert>
      ) : hasAnyFailureSignal ? (
        <Alert
          variant="destructive"
          data-testid="inspection-failure-banner"
          className="border-deny/60 bg-deny/5"
        >
          <ShieldAlert className="size-4" aria-hidden="true" />
          <AlertTitle>Signature verification failed on returned links</AlertTitle>
          <AlertDescription className="text-xs leading-relaxed">
            The response did not include failing_step or reason_code, but{" "}
            {signatureInvalidIndices.map((index) => `Link ${index}`).join(", ")}{" "}
            {signatureInvalidIndices.length === 1 ? "reports" : "report"}{" "}
            <span className="font-mono">signature_valid=false</span>.
          </AlertDescription>
        </Alert>
      ) : (
        <Alert
          data-testid="inspection-no-failure"
          className="border-allow/45 bg-allow/5"
        >
          <ShieldQuestion className="size-4 text-allow" aria-hidden="true" />
          <AlertTitle>No failing verification step reported</AlertTitle>
          <AlertDescription className="text-xs leading-relaxed">
            The response contained no <span className="font-mono">failing_step</span>,{" "}
            <span className="font-mono">reason_code</span>, or per-link failing codes. Signature
            status is shown per link; absence of a failure report is not a claim that the token is
            valid.
          </AlertDescription>
        </Alert>
      )}

      <Card className="gap-0 py-0" data-testid="inspection-summary">
        <CardHeader className="border-b border-border/70 px-4 py-3">
          <CardTitle className="flex items-center gap-2 text-sm">
            <ScanSearch className="size-4 text-muted-foreground" aria-hidden="true" />
            Inspection summary
          </CardTitle>
          <CardDescription className="text-xs leading-relaxed">
            Returned by <span className="font-mono">POST /tokens/inspect</span> via the adapter&apos;s
            structured deserialization. Missing fields stay{" "}
            <span className="font-mono">not reported</span> and are never inferred.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3 px-4 py-4">
          <dl className="grid grid-cols-2 gap-x-4 gap-y-2.5 text-xs sm:grid-cols-3 lg:grid-cols-6">
            <div className="min-w-0">
              <dt className="font-mono text-[10px] tracking-wide text-muted-foreground uppercase">
                System
              </dt>
              <dd className="font-mono break-all text-foreground">{inspection.system}</dd>
            </div>
            <div className="min-w-0">
              <dt className="font-mono text-[10px] tracking-wide text-muted-foreground uppercase">
                Suite
              </dt>
              <dd className="font-mono break-all text-foreground">
                {inspection.suite ?? "not reported"}
              </dd>
            </div>
            <div className="min-w-0">
              <dt className="font-mono text-[10px] tracking-wide text-muted-foreground uppercase">
                Total bytes
              </dt>
              <dd className="font-mono text-foreground">
                {formatByteSize(inspection.total_bytes)}
              </dd>
            </div>
            <div className="min-w-0">
              <dt className="font-mono text-[10px] tracking-wide text-muted-foreground uppercase">
                Links
              </dt>
              <dd className="font-mono text-foreground">{summary.links.length}</dd>
            </div>
            <div className="min-w-0">
              <dt className="font-mono text-[10px] tracking-wide text-muted-foreground uppercase">
                Attenuation chain
              </dt>
              <dd>
                <Badge
                  variant="outline"
                  className={cn("gap-1.5 font-medium", monotonic.className)}
                  data-testid="chain-monotonic-status"
                  title={
                    summary.diffCount === 0
                      ? "No scope_diff_from_parent was reported on any link."
                      : summary.nonMonotonicIndices.length > 0
                        ? `Non-monotonic links: ${summary.nonMonotonicIndices.map((index) => `Link ${index}`).join(", ")}`
                        : `${summary.diffCount} scope diffs reported, all narrowing_ok=true.`
                  }
                >
                  <MonotonicIcon
                    className={cn("size-3", monotonic.iconClassName)}
                    aria-hidden="true"
                  />
                  {monotonic.label}
                </Badge>
              </dd>
            </div>
            <div className="min-w-0">
              <dt className="font-mono text-[10px] tracking-wide text-muted-foreground uppercase">
                Flags
              </dt>
              <dd className="flex flex-col gap-0.5 text-[11px] text-foreground">
                <span>
                  failing links:{" "}
                  <span className="font-mono">{failingIndices.size}</span>
                </span>
                <span>
                  expiry widened:{" "}
                  <span className="font-mono">{summary.expiryWidenedIndices.length}</span>
                </span>
              </dd>
            </div>
          </dl>
          {summary.nonMonotonicIndices.length > 0 ? (
            <p className="flex items-start gap-1.5 rounded-md border border-deny/50 bg-deny/5 px-2.5 py-2 text-[11px] leading-snug text-foreground">
              <AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-deny" aria-hidden="true" />
              <span>
                Non-monotonic attenuation reported on{" "}
                <span className="font-mono">
                  {summary.nonMonotonicIndices.map((index) => `Link ${index}`).join(", ")}
                </span>
                .
              </span>
            </p>
          ) : null}
        </CardContent>
      </Card>

      <section aria-labelledby="delegation-chain-heading" className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2
            id="delegation-chain-heading"
            className="flex items-center gap-2 text-sm font-semibold text-foreground"
          >
            <GitBranch className="size-4 text-muted-foreground" aria-hidden="true" />
            Delegation chain
          </h2>
          <Badge variant="outline" className="font-mono text-[10px]">
            {summary.links.length} link{summary.links.length === 1 ? "" : "s"} · ordered by index
          </Badge>
        </div>

        {summary.links.length === 0 ? (
          <EmptyState
            icon={GitBranch}
            title="No structured links returned"
            description="The inspection response did not include any delegation links. The generic hex/JSON view below shows whatever raw material the backend returned."
          />
        ) : (
          <ol className="space-y-3" aria-label="Delegation chain links">
            {summary.links.map((link) => (
              <li key={link.index}>
                <ChainLinkCard link={link} failing={failingIndices.has(link.index)} />
              </li>
            ))}
          </ol>
        )}
      </section>

      <ExpiryTimeline model={timeline} />

      <GenericInspectionView inspection={inspection} />

      <p
        className="text-[11px] leading-snug text-muted-foreground"
        data-testid="inspection-provenance"
      >
        Inspection source: <span className="font-mono">POST /tokens/inspect</span> · system{" "}
        <span className="font-mono">{inspection.system}</span> · keys live in memory; this is a
        simulation. &ldquo;Not reported&rdquo; means the field was absent from the API response.
      </p>
    </div>
  );
}
