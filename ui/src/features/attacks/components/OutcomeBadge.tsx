import {
  CheckCircle2,
  CircleHelp,
  CircleSlash,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";

import type { OutcomeBadgeInfo, OutcomeBadgeKind } from "../decision-outcome";

const STYLES: Record<
  OutcomeBadgeKind,
  { icon: LucideIcon; className: string; iconClassName: string }
> = {
  blocked: {
    icon: ShieldCheck,
    className: "border-allow/50 bg-allow/10 text-foreground",
    iconClassName: "text-allow",
  },
  succeeded: {
    icon: ShieldAlert,
    className: "border-deny/60 bg-deny/10 text-foreground",
    iconClassName: "text-deny",
  },
  na: {
    icon: CircleSlash,
    className: "border-border bg-muted/40 text-muted-foreground",
    iconClassName: "text-muted-foreground",
  },
  false_denial: {
    icon: ShieldX,
    className: "border-warn/60 bg-warn/10 text-foreground",
    iconClassName: "text-warn",
  },
  allowed: {
    icon: CheckCircle2,
    className: "border-border bg-muted/40 text-foreground",
    iconClassName: "text-muted-foreground",
  },
};

export interface OutcomeBadgeProps {
  info: OutcomeBadgeInfo;
  className?: string;
}

/**
 * Outcome badge that pairs an icon with text (never color alone).
 * `data-outcome` exposes the semantic kind for styling and tests.
 */
export function OutcomeBadge({ info, className }: OutcomeBadgeProps) {
  const style = STYLES[info.kind];
  const Icon: LucideIcon = style.icon ?? CircleHelp;
  return (
    <Badge
      variant="outline"
      className={cn("gap-1.5 font-medium", style.className, className)}
      title={info.description}
      data-outcome={info.kind}
    >
      <Icon className={cn("size-3", style.iconClassName)} aria-hidden="true" />
      <span>{info.label}</span>
      <span className="font-mono text-[10px] tracking-wide opacity-80">{info.code}</span>
    </Badge>
  );
}
