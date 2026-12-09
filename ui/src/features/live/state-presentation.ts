import {
  Ban,
  CheckCircle2,
  CircleDot,
  ShieldAlert,
  XCircle,
  type LucideIcon,
} from "lucide-react";

import type { EntityState } from "./types";

export const NODE_STATE_CLASS: Record<EntityState, string> = {
  valid: "border-border bg-card",
  allowed: "border-allow/70 bg-allow/8",
  denied: "border-deny/70 bg-deny/8",
  revoked: "border-revoked/70 bg-revoked/8",
  attacker: "border-attacker/70 bg-attacker/8",
};

export const NODE_STATE_TEXT: Record<EntityState, string> = {
  valid: "text-muted-foreground",
  allowed: "text-allow",
  denied: "text-deny",
  revoked: "text-revoked",
  attacker: "text-attacker",
};

export const EDGE_STATE_COLOR: Record<EntityState, string> = {
  valid: "var(--border)",
  allowed: "var(--allow)",
  denied: "var(--deny)",
  revoked: "var(--revoked)",
  attacker: "var(--attacker)",
};

export const NODE_STATE_ICON: Record<EntityState, LucideIcon> = {
  valid: CircleDot,
  allowed: CheckCircle2,
  denied: XCircle,
  revoked: Ban,
  attacker: ShieldAlert,
};
