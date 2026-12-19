import type { TokenInspection, TokenInspectRequest } from "@/api/client";

export type InspectionResult = TokenInspection;
export type InspectRequest = TokenInspectRequest;
export type Link = NonNullable<TokenInspection["links"]>[number];
export type LinkScope = NonNullable<Link["scope"]>;
export type LinkScopeDiff = NonNullable<Link["scope_diff_from_parent"]>;
export type LinkCaveatChange = NonNullable<LinkScopeDiff["caveat_changes"]>[number];
export type LinkAction = LinkScope["actions"][number];

export type ChainMonotonicStatus = "monotonic" | "non-monotonic" | "not-reported";
export type ExpiryWindowStatus = "window" | "point" | "missing" | "inverted";

export interface ChainSummary {
  /** Links sorted by their reported index. */
  links: Link[];
  diffCount: number;
  monotonic: ChainMonotonicStatus;
  nonMonotonicIndices: number[];
  /** Indices of links with at least one failing reason code. */
  failingLinkIndices: number[];
  /** Indices whose scope diff reports expiry_ok === false. */
  expiryWidenedIndices: number[];
  failingStep: string | null;
  reasonCode: string | null;
}

export interface ExpiryTimelineRow {
  link: Link;
  index: number;
  notBefore: number | null;
  expiresAt: number | null;
  /** expires_at - not_before when both are reported, even if negative. */
  duration: number | null;
  status: ExpiryWindowStatus;
  /** Percent positions along the inspected chain's own [min, max] time axis. */
  startPct: number | null;
  endPct: number | null;
  widthPct: number | null;
  failing: boolean;
  expiryWidened: boolean;
}

export interface ExpiryTimelineModel {
  rows: ExpiryTimelineRow[];
  min: number | null;
  max: number | null;
  hasTimestamps: boolean;
}
