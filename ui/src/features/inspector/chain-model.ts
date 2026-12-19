import type { ExpiryTimelineModel, ExpiryTimelineRow, InspectionResult, Link } from "./types";

function finite(value: number | null | undefined): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

export function sortLinks(links: readonly Link[] | null | undefined): Link[] {
  if (!links || links.length === 0) {
    return [];
  }
  return [...links].sort((left, right) => left.index - right.index);
}

export function summarizeChain(inspection: InspectionResult): {
  links: Link[];
  diffCount: number;
  monotonic: "monotonic" | "non-monotonic" | "not-reported";
  nonMonotonicIndices: number[];
  failingLinkIndices: number[];
  expiryWidenedIndices: number[];
  failingStep: string | null;
  reasonCode: string | null;
} {
  const links = sortLinks(inspection.links);
  let diffCount = 0;
  const nonMonotonicIndices: number[] = [];
  const failingLinkIndices: number[] = [];
  const expiryWidenedIndices: number[] = [];
  for (const link of links) {
    const diff = link.scope_diff_from_parent;
    if (diff) {
      diffCount += 1;
      if (diff.narrowing_ok === false) {
        nonMonotonicIndices.push(link.index);
      }
      if (diff.expiry_ok === false) {
        expiryWidenedIndices.push(link.index);
      }
    }
    if ((link.failing_reason_codes ?? []).length > 0) {
      failingLinkIndices.push(link.index);
    }
  }
  const monotonic =
    diffCount === 0 ? "not-reported" : nonMonotonicIndices.length === 0 ? "monotonic" : "non-monotonic";
  return {
    links,
    diffCount,
    monotonic,
    nonMonotonicIndices,
    failingLinkIndices,
    expiryWidenedIndices,
    failingStep: inspection.failing_step ?? null,
    reasonCode: inspection.reason_code ?? null,
  };
}

export function buildExpiryTimeline(inspection: InspectionResult): ExpiryTimelineModel {
  const links = sortLinks(inspection.links);
  const entries = links.map((link) => ({
    link,
    notBefore: finite(link.not_before),
    expiresAt: finite(link.expires_at ?? link.scope?.expires_at),
  }));
  const timestamps: number[] = [];
  for (const entry of entries) {
    if (entry.notBefore !== null) {
      timestamps.push(entry.notBefore);
    }
    if (entry.expiresAt !== null) {
      timestamps.push(entry.expiresAt);
    }
  }
  if (timestamps.length === 0) {
    return { rows: [], min: null, max: null, hasTimestamps: false };
  }
  const min = Math.min(...timestamps);
  const max = Math.max(...timestamps);
  const range = max - min;
  const percentOf = (value: number): number => {
    if (range <= 0) {
      return 50;
    }
    return Math.min(100, Math.max(0, ((value - min) / range) * 100));
  };

  const rows: ExpiryTimelineRow[] = entries.map(({ link, notBefore, expiresAt }) => {
    const diff = link.scope_diff_from_parent ?? null;
    const failing = (link.failing_reason_codes ?? []).length > 0;
    const expiryWidened = diff?.expiry_ok === false;
    if (notBefore === null && expiresAt === null) {
      return {
        link,
        index: link.index,
        notBefore,
        expiresAt,
        duration: null,
        status: "missing",
        startPct: null,
        endPct: null,
        widthPct: null,
        failing,
        expiryWidened,
      };
    }
    if (notBefore !== null && expiresAt !== null) {
      const duration = expiresAt - notBefore;
      const startPct = percentOf(notBefore);
      const endPct = percentOf(expiresAt);
      if (duration < 0) {
        return {
          link,
          index: link.index,
          notBefore,
          expiresAt,
          duration,
          status: "inverted",
          startPct,
          endPct,
          widthPct: 0,
          failing,
          expiryWidened,
        };
      }
      return {
        link,
        index: link.index,
        notBefore,
        expiresAt,
        duration,
        status: "window",
        startPct,
        endPct,
        widthPct: Math.max(0, endPct - startPct),
        failing,
        expiryWidened,
      };
    }
    const point = percentOf((notBefore ?? expiresAt) as number);
    return {
      link,
      index: link.index,
      notBefore,
      expiresAt,
      duration: null,
      status: "point",
      startPct: point,
      endPct: point,
      widthPct: 0,
      failing,
      expiryWidened,
    };
  });

  return { rows, min, max, hasTimestamps: true };
}
