import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  CircleHelp,
  Clock3,
  GitBranch,
  Minus,
  Plus,
  ShieldCheck,
  ShieldQuestion,
  ShieldX,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";

import {
  formatByteSize,
  formatCaveatValue,
  formatSimSeconds,
  formatSimWindow,
  truncateHash,
  type CaveatDisplayValue,
} from "../format";
import type { Link, LinkCaveatChange, LinkScopeDiff } from "../types";

export interface ChainLinkCardProps {
  link: Link;
  failing: boolean;
}

type CheckState = "pass" | "fail" | "unknown";

function checkState(value: boolean | null | undefined): CheckState {
  if (value === true) {
    return "pass";
  }
  if (value === false) {
    return "fail";
  }
  return "unknown";
}

function CheckFlag({
  label,
  state,
  passText,
  failText,
  unknownText,
}: {
  label: string;
  state: CheckState;
  passText: string;
  failText: string;
  unknownText: string;
}) {
  const Icon: LucideIcon =
    state === "pass" ? CheckCircle2 : state === "fail" ? AlertTriangle : CircleHelp;
  const iconClass =
    state === "pass" ? "text-allow" : state === "fail" ? "text-deny" : "text-muted-foreground";
  const text = state === "pass" ? passText : state === "fail" ? failText : unknownText;
  const boxClass =
    state === "pass"
      ? "border-allow/40 bg-allow/5"
      : state === "fail"
        ? "border-deny/50 bg-deny/5"
        : "border-border/70 bg-muted/20";
  return (
    <div
      className={cn("flex items-start gap-1.5 rounded-md border px-2 py-1.5", boxClass)}
      data-flag-state={state}
      data-testid={`flag-${label}`}
    >
      <Icon className={cn("mt-0.5 size-3.5 shrink-0", iconClass)} aria-hidden="true" />
      <div className="min-w-0">
        <dt className="font-mono text-[10px] tracking-wide text-muted-foreground uppercase">
          {label}
        </dt>
        <dd className="text-[11px] leading-snug text-foreground">{text}</dd>
      </div>
    </div>
  );
}

function signatureStatus(value: boolean | null | undefined): {
  icon: LucideIcon;
  label: string;
  className: string;
  iconClassName: string;
} {
  if (value === true) {
    return {
      icon: ShieldCheck,
      label: "signature valid",
      className: "border-allow/50 bg-allow/10 text-foreground",
      iconClassName: "text-allow",
    };
  }
  if (value === false) {
    return {
      icon: ShieldX,
      label: "signature invalid",
      className: "border-deny/60 bg-deny/10 text-foreground",
      iconClassName: "text-deny",
    };
  }
  return {
    icon: ShieldQuestion,
    label: "signature not reported",
    className: "border-border bg-muted/30 text-muted-foreground",
    iconClassName: "text-muted-foreground",
  };
}

function caveatChangeKind(change: LinkCaveatChange): "added" | "removed" | "changed" {
  if ((change.parent === null || change.parent === undefined) && change.child != null) {
    return "added";
  }
  if (change.parent != null && (change.child === null || change.child === undefined)) {
    return "removed";
  }
  return "changed";
}

function CaveatChangeRow({ change }: { change: LinkCaveatChange }) {
  const kind = caveatChangeKind(change);
  const Icon: LucideIcon = kind === "added" ? Plus : kind === "removed" ? Minus : ArrowRight;
  const iconClass = kind === "added" ? "text-allow" : kind === "removed" ? "text-deny" : "text-warn";
  return (
    <li className="flex flex-wrap items-baseline gap-x-1.5 gap-y-0.5 font-mono text-[11px]">
      <Icon className={cn("size-3 shrink-0 self-center", iconClass)} aria-hidden="true" />
      <span className="font-medium text-foreground">{change.name}</span>
      <span className="text-muted-foreground">{kind}</span>
      <span className="text-muted-foreground">
        {formatCaveatValue(change.parent as CaveatDisplayValue)} →{" "}
        {formatCaveatValue(change.child as CaveatDisplayValue)}
      </span>
    </li>
  );
}

function ScopeDiffBlock({ diff }: { diff: LinkScopeDiff }) {
  const added = diff.added_actions ?? [];
  const removed = diff.removed_actions ?? [];
  const caveatChanges = diff.caveat_changes ?? [];
  const narrowingState = checkState(diff.narrowing_ok);
  const expiryState = checkState(diff.expiry_ok);
  const depthState = checkState(diff.depth_ok);

  return (
    <section className="space-y-2.5" aria-label="Scope diff from parent">
      <h4 className="font-mono text-[10px] font-medium tracking-[0.14em] text-muted-foreground uppercase">
        Scope diff from parent
      </h4>

      <dl className="grid gap-1.5 sm:grid-cols-3">
        <CheckFlag
          label="attenuation"
          state={narrowingState}
          passText="monotonic: child scope narrows or matches parent"
          failText="non-monotonic: child scope is wider than parent"
          unknownText="narrowing_ok not reported"
        />
        <CheckFlag
          label="expiry"
          state={expiryState}
          passText="within parent expiry"
          failText="widened beyond parent expiry"
          unknownText="expiry_ok not reported"
        />
        <CheckFlag
          label="depth"
          state={depthState}
          passText="within parent depth cap"
          failText="widened beyond parent depth cap"
          unknownText="depth_ok not reported"
        />
      </dl>

      <div className="space-y-1.5 rounded-md border border-border/70 bg-muted/15 px-2.5 py-2">
        <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
          <span className="font-mono text-[10px] tracking-wide text-muted-foreground uppercase">
            resource
          </span>
          <span className="font-mono break-all text-muted-foreground">
            {diff.parent_resource ?? "—"}
          </span>
          <ArrowRight className="size-3 text-muted-foreground" aria-hidden="true" />
          <span className="font-mono break-all text-foreground">
            {diff.child_resource ?? "—"}
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
          <span className="font-mono text-[10px] tracking-wide text-muted-foreground uppercase">
            expiry
          </span>
          <span className="font-mono text-muted-foreground">
            {formatSimSeconds(diff.parent_expires_at)}
          </span>
          <ArrowRight className="size-3 text-muted-foreground" aria-hidden="true" />
          <span className="font-mono text-foreground">
            {formatSimSeconds(diff.child_expires_at)}
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
          <span className="font-mono text-[10px] tracking-wide text-muted-foreground uppercase">
            max depth
          </span>
          <span className="font-mono text-muted-foreground">
            {diff.parent_max_depth ?? "—"}
          </span>
          <ArrowRight className="size-3 text-muted-foreground" aria-hidden="true" />
          <span className="font-mono text-foreground">{diff.child_max_depth ?? "—"}</span>
        </div>
      </div>

      <div className="space-y-1.5">
        <p className="text-[11px] font-medium text-foreground">Scope actions</p>
        <div className="flex flex-wrap gap-1.5">
          {added.map((action) => (
            <Badge
              key={`added-${action}`}
              variant="outline"
              className="gap-1 border-allow/50 bg-allow/10 font-mono text-[10px] text-foreground"
            >
              <Plus className="size-3 text-allow" aria-hidden="true" />
              {action} added
            </Badge>
          ))}
          {removed.map((action) => (
            <Badge
              key={`removed-${action}`}
              variant="outline"
              className="gap-1 border-deny/50 bg-deny/10 font-mono text-[10px] text-foreground"
            >
              <Minus className="size-3 text-deny" aria-hidden="true" />
              {action} removed
            </Badge>
          ))}
          {added.length === 0 && removed.length === 0 ? (
            <span className="text-[11px] text-muted-foreground">
              No action additions or removals reported.
            </span>
          ) : null}
        </div>
      </div>

      <div className="space-y-1.5">
        <p className="text-[11px] font-medium text-foreground">Caveat changes</p>
        {caveatChanges.length > 0 ? (
          <ul className="space-y-1 rounded-md border border-border/70 bg-muted/15 px-2.5 py-2">
            {caveatChanges.map((change) => (
              <CaveatChangeRow key={change.name} change={change} />
            ))}
          </ul>
        ) : (
          <p className="text-[11px] text-muted-foreground">No caveat changes reported.</p>
        )}
      </div>
    </section>
  );
}

export function ChainLinkCard({ link, failing }: ChainLinkCardProps) {
  const signature = signatureStatus(link.signature_valid);
  const SignatureIcon = signature.icon;
  const scope = link.scope ?? null;
  const diff = link.scope_diff_from_parent ?? null;
  const failingCodes = link.failing_reason_codes ?? [];
  const headingId = `chain-link-${link.index}-title`;
  const isRoot = link.index === 0;

  return (
    <article
      id={`chain-link-${link.index}`}
      aria-labelledby={headingId}
      data-testid={`chain-link-${link.index}`}
      data-failing={failing ? "true" : "false"}
      className={cn(
        "space-y-3 rounded-lg border bg-card px-3.5 py-3.5 shadow-xs",
        failing ? "border-deny/60 ring-1 ring-deny/25" : "border-border/80",
      )}
    >
      <header className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0 space-y-0.5">
          <h3 id={headingId} className="flex flex-wrap items-center gap-1.5 text-sm font-medium">
            <span>Link {link.index}</span>
            {isRoot ? (
              <Badge variant="outline" className="font-mono text-[10px]">
                root
              </Badge>
            ) : null}
          </h3>
          <p className="font-mono text-[11px] break-all text-muted-foreground">
            {link.subject ?? "subject not reported"}
            {link.issuer ? ` · issued by ${link.issuer}` : ""}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <Badge variant="outline" className={cn("gap-1.5", signature.className)}>
            <SignatureIcon className={cn("size-3", signature.iconClassName)} aria-hidden="true" />
            {signature.label}
          </Badge>
          {failing ? (
            <Badge
              variant="outline"
              className="gap-1.5 border-deny/60 bg-deny/10 text-foreground"
              data-testid={`failing-badge-${link.index}`}
            >
              <AlertTriangle className="size-3 text-deny" aria-hidden="true" />
              failing link
            </Badge>
          ) : null}
        </div>
      </header>

      {failing ? (
        <div
          className="rounded-md border border-deny/50 bg-deny/5 px-2.5 py-2"
          role="group"
          aria-label="Failing reason codes"
        >
          <p className="flex items-center gap-1.5 text-[11px] font-medium text-foreground">
            <AlertTriangle className="size-3.5 text-deny" aria-hidden="true" />
            Failing reason codes
          </p>
          <div className="mt-1 flex flex-wrap gap-1">
            {failingCodes.map((code) => (
              <Badge
                key={code}
                variant="outline"
                className="border-deny/50 bg-deny/10 font-mono text-[10px] text-foreground"
              >
                {code}
              </Badge>
            ))}
          </div>
        </div>
      ) : null}

      <div className="flex items-start gap-2 rounded-md border border-border/60 bg-muted/20 px-2.5 py-2 text-[11px]">
        <GitBranch className="mt-0.5 size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
        <div className="min-w-0 space-y-0.5">
          <p className="font-mono text-[10px] tracking-wide text-muted-foreground uppercase">
            Parent-hash linkage
          </p>
          {link.parent_hash ? (
            <p className="text-foreground">
              Reported parent hash:{" "}
              <span className="font-mono break-all" title={link.parent_hash}>
                {truncateHash(link.parent_hash)}
              </span>
            </p>
          ) : isRoot ? (
            <p className="text-muted-foreground">Root link — no parent hash reported.</p>
          ) : (
            <p className="flex items-center gap-1 text-warn">
              <AlertTriangle className="size-3" aria-hidden="true" />
              Parent hash not reported; linkage cannot be shown.
            </p>
          )}
        </div>
      </div>

      <dl className="grid grid-cols-2 gap-x-3 gap-y-2 text-xs sm:grid-cols-4">
        <div className="min-w-0">
          <dt className="font-mono text-[10px] tracking-wide text-muted-foreground uppercase">
            Issuer
          </dt>
          <dd className="font-mono break-all text-foreground">{link.issuer ?? "—"}</dd>
        </div>
        <div className="min-w-0">
          <dt className="font-mono text-[10px] tracking-wide text-muted-foreground uppercase">
            JTI
          </dt>
          <dd className="font-mono break-all text-foreground" title={link.jti ?? undefined}>
            {link.jti ? truncateHash(link.jti, 10, 8) : "—"}
          </dd>
        </div>
        <div className="min-w-0">
          <dt className="font-mono text-[10px] tracking-wide text-muted-foreground uppercase">
            Signature algorithm
          </dt>
          <dd className="font-mono break-all text-foreground">
            {link.signature_algorithm ?? "—"}
          </dd>
        </div>
        <div className="min-w-0">
          <dt className="font-mono text-[10px] tracking-wide text-muted-foreground uppercase">
            Link bytes
          </dt>
          <dd className="font-mono text-foreground">{formatByteSize(link.link_bytes)}</dd>
        </div>
        <div className="min-w-0">
          <dt className="font-mono text-[10px] tracking-wide text-muted-foreground uppercase">
            Depth / max depth
          </dt>
          <dd className="font-mono text-foreground">
            {link.depth ?? "—"} / {link.max_depth ?? "—"}
          </dd>
        </div>
        <div className="min-w-0">
          <dt className="font-mono text-[10px] tracking-wide text-muted-foreground uppercase">
            Not before
          </dt>
          <dd className="font-mono text-foreground">{formatSimSeconds(link.not_before)}</dd>
        </div>
        <div className="min-w-0">
          <dt className="font-mono text-[10px] tracking-wide text-muted-foreground uppercase">
            Expires at
          </dt>
          <dd className="font-mono text-foreground">
            {formatSimSeconds(link.expires_at ?? scope?.expires_at)}
          </dd>
        </div>
        <div className="min-w-0">
          <dt className="font-mono text-[10px] tracking-wide text-muted-foreground uppercase">
            Window
          </dt>
          <dd className="flex items-start gap-1 text-[11px] text-foreground">
            <Clock3 className="mt-0.5 size-3 shrink-0 text-muted-foreground" aria-hidden="true" />
            <span>{formatSimWindow(link.not_before, link.expires_at ?? scope?.expires_at)}</span>
          </dd>
        </div>
      </dl>

      <section className="space-y-1.5" aria-label="Link scope">
        <h4 className="font-mono text-[10px] font-medium tracking-[0.14em] text-muted-foreground uppercase">
          Scope
        </h4>
        {scope ? (
          <div className="space-y-1.5 rounded-md border border-border/70 bg-muted/15 px-2.5 py-2">
            <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
              <span className="font-mono text-[10px] tracking-wide text-muted-foreground uppercase">
                resource
              </span>
              <span className="font-mono break-all text-foreground">{scope.resource}</span>
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="font-mono text-[10px] tracking-wide text-muted-foreground uppercase">
                actions
              </span>
              {scope.actions.length > 0 ? (
                scope.actions.map((action) => (
                  <Badge key={action} variant="outline" className="font-mono text-[10px]">
                    {action}
                  </Badge>
                ))
              ) : (
                <span className="text-[11px] text-muted-foreground">none reported</span>
              )}
            </div>
            {scope.caveats && Object.keys(scope.caveats).length > 0 ? (
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="font-mono text-[10px] tracking-wide text-muted-foreground uppercase">
                  caveats
                </span>
                {Object.entries(scope.caveats).map(([key, value]) => (
                  <Badge key={key} variant="outline" className="font-mono text-[10px]">
                    {key}={formatCaveatValue(value)}
                  </Badge>
                ))}
              </div>
            ) : null}
            <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-muted-foreground">
              <span>
                expires_at:{" "}
                <span className="font-mono text-foreground">
                  {formatSimSeconds(scope.expires_at)}
                </span>
              </span>
              <span>
                max_depth:{" "}
                <span className="font-mono text-foreground">{scope.max_depth ?? "—"}</span>
              </span>
            </div>
          </div>
        ) : (
          <p className="rounded-md border border-dashed border-border px-2.5 py-2 text-[11px] text-muted-foreground">
            No scope reported for this link.
          </p>
        )}
      </section>

      {diff ? (
        <ScopeDiffBlock diff={diff} />
      ) : (
        <p className="rounded-md border border-dashed border-border px-2.5 py-2 text-[11px] text-muted-foreground">
          {isRoot
            ? "Root link: no parent scope diff."
            : "No scope diff from parent was reported for this link."}
        </p>
      )}
    </article>
  );
}
