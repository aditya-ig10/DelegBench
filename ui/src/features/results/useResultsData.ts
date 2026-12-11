import { useQuery, type UseQueryResult } from "@tanstack/react-query";
import { useMemo } from "react";

import { api, type ResultsSummary } from "@/api/client";
import {
  DEFAULT_RESULTS_VIEW_META,
  deriveSummaryForSeeds,
  type DecisionRecord,
  type ResultsViewMeta,
} from "@/features/results/model";

export const DECISIONS_PAGE_LIMIT = 1000;
export const DECISIONS_MAX_PAGES = 500;

export interface AllDecisionsResult {
  decisions: DecisionRecord[];
  total: number;
}

/**
 * Fetch the full decision log for a run, paging through `GET /runs/{id}/decisions`.
 *
 * Seed filtering needs every decision record: the harness summary has no
 * per-seed breakdown. The run bundle is immutable, so the result is cached
 * indefinitely for the lifetime of the client.
 */
export async function fetchAllDecisions(
  runId: string,
  options: { signal?: AbortSignal; maxPages?: number; pageLimit?: number } = {},
): Promise<AllDecisionsResult> {
  const pageLimit = options.pageLimit ?? DECISIONS_PAGE_LIMIT;
  const maxPages = options.maxPages ?? DECISIONS_MAX_PAGES;
  const decisions: DecisionRecord[] = [];
  let offset = 0;
  let total = 0;
  for (let page = 0; page < maxPages; page += 1) {
    if (options.signal?.aborted) {
      throw new Error("Decision fetch aborted");
    }
    const response = await api.getRunDecisions(runId, { offset, limit: pageLimit });
    total = response.total;
    if (response.items.length === 0) {
      break;
    }
    decisions.push(...response.items);
    offset += response.items.length;
    if (offset >= total) {
      break;
    }
  }
  if (decisions.length < total) {
    throw new Error(
      `Decision log incomplete: fetched ${decisions.length} of ${total} records. ` +
        "Refusing to derive seed-subset metrics from a partial log.",
    );
  }
  return { decisions, total };
}

export interface ResultsDataInput {
  summary: ResultsSummary | undefined;
  runId: string | null | undefined;
  selectedSeeds: number[];
}

export type ResultsDataStatus = "idle" | "loading" | "error" | "ready";

export interface ResultsDataResult {
  summary: ResultsSummary | undefined;
  meta: ResultsViewMeta;
  status: ResultsDataStatus;
  error: Error | null;
  /** True while a seed subset is selected and the decision log is being fetched. */
  isDeriving: boolean;
  /** True when the run summary exists but has no recorded seeds. */
  hasSeeds: boolean;
  refetch: () => void;
}

function toError(value: unknown): Error {
  if (value instanceof Error) {
    return value;
  }
  return new Error(typeof value === "string" ? value : "Could not load decisions for the seed subset.");
}

/**
 * Resolve the summary shown by the Results explorer.
 *
 * - No seed subset: the API/harness summary is shown unchanged (`source: "api"`).
 * - Seed subset: every decision record is fetched and metrics are recomputed
 *   client-side with the harness definitions. p99 bootstrap CIs, audit
 *   completeness, revocation metrics and adaptive curves are NOT recomputed and
 *   are surfaced as N/A / empty with an explanatory notice.
 */
export function useResultsData({
  summary,
  runId,
  selectedSeeds,
}: ResultsDataInput): ResultsDataResult {
  const allSeeds = useMemo(() => summary?.seeds ?? [], [summary]);
  const selected = useMemo(
    () => allSeeds.filter((seed) => selectedSeeds.includes(seed)),
    [allSeeds, selectedSeeds],
  );
  const hasSeeds = allSeeds.length > 0;
  const isSubset = hasSeeds && selected.length !== allSeeds.length;

  const decisionsQuery: UseQueryResult<AllDecisionsResult, Error> = useQuery({
    queryKey: ["results", "all-decisions", runId ?? ""] as const,
    queryFn: ({ signal }) => {
      if (!runId) {
        throw new Error("No run selected.");
      }
      return fetchAllDecisions(runId, { signal });
    },
    enabled: Boolean(runId) && Boolean(summary) && isSubset,
    staleTime: Number.POSITIVE_INFINITY,
    gcTime: 10 * 60 * 1000,
    retry: 0,
    refetchOnWindowFocus: false,
  });

  const derivedSummary = useMemo(() => {
    if (!summary || !isSubset || !decisionsQuery.data) {
      return undefined;
    }
    return deriveSummaryForSeeds(summary, decisionsQuery.data.decisions, selected);
  }, [summary, isSubset, decisionsQuery.data, selected]);

  if (!summary) {
    return {
      summary: undefined,
      meta: DEFAULT_RESULTS_VIEW_META,
      status: "idle",
      error: null,
      isDeriving: false,
      hasSeeds: false,
      refetch: () => undefined,
    };
  }

  if (!isSubset) {
    return {
      summary,
      meta: DEFAULT_RESULTS_VIEW_META,
      status: "ready",
      error: null,
      isDeriving: false,
      hasSeeds,
      refetch: () => undefined,
    };
  }

  const error = decisionsQuery.error ? toError(decisionsQuery.error) : null;
  if (error) {
    return {
      summary: undefined,
      meta: { source: "derived from decisions (seed subset)", seedFiltered: true },
      status: "error",
      error,
      isDeriving: false,
      hasSeeds,
      refetch: () => {
        void decisionsQuery.refetch();
      },
    };
  }

  if (!derivedSummary) {
    return {
      summary: undefined,
      meta: { source: "derived from decisions (seed subset)", seedFiltered: true },
      status: "loading",
      error: null,
      isDeriving: true,
      hasSeeds,
      refetch: () => {
        void decisionsQuery.refetch();
      },
    };
  }

  return {
    summary: derivedSummary,
    meta: { source: "derived from decisions (seed subset)", seedFiltered: true },
    status: "ready",
    error: null,
    isDeriving: false,
    hasSeeds,
    refetch: () => {
      void decisionsQuery.refetch();
    },
  };
}

/** Keep a valid selection when the summary (or run) changes. */
export function normalizeSeedSelection(
  allSeeds: number[],
  current: number[] | null,
): number[] {
  if (current == null) {
    return [...allSeeds];
  }
  const allowed = new Set(allSeeds);
  return current.filter((seed) => allowed.has(seed));
}

export function toggleSeed(selected: number[], seed: number): number[] {
  if (selected.includes(seed)) {
    return selected.filter((item) => item !== seed);
  }
  return [...selected, seed];
}
