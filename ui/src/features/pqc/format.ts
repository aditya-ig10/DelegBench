import type { DataProvenanceFooterProps } from "@/components/provenance/DataProvenanceFooter";

import type { PqcBenchmarkResult } from "./types";

export function formatBytes(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) {
    return "—";
  }
  return `${Math.round(value).toLocaleString("en-US")} B`;
}

export function formatBytesCompact(value: number): string {
  if (!Number.isFinite(value)) {
    return "—";
  }
  if (value >= 1_000_000) {
    return `${(value / 1_000_000).toFixed(1)} MB`;
  }
  if (value >= 1_000) {
    return `${(value / 1_000).toFixed(1)} kB`;
  }
  return `${Math.round(value)} B`;
}

export function formatDurationNs(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) {
    return "—";
  }
  if (value < 1_000) {
    return `${value.toFixed(1)} ns`;
  }
  if (value < 1_000_000) {
    return `${(value / 1_000).toFixed(2)} µs`;
  }
  if (value < 1_000_000_000) {
    return `${(value / 1_000_000).toFixed(3)} ms`;
  }
  return `${(value / 1_000_000_000).toFixed(3)} s`;
}

export function nsToMs(value: number | null | undefined): number | null {
  if (value === null || value === undefined || !Number.isFinite(value)) {
    return null;
  }
  return value / 1_000_000;
}

export function formatMs(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) {
    return "—";
  }
  if (value < 0.001) {
    return `${(value * 1_000).toFixed(2)} µs`;
  }
  if (value < 1) {
    return `${(value * 1_000).toFixed(0)} µs`;
  }
  return `${value.toFixed(3)} ms`;
}

export function formatRate(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) {
    return "—";
  }
  return `${Math.round(value).toLocaleString("en-US")}/s`;
}

export function formatTimestamp(value: string | null | undefined): string {
  if (!value) {
    return "—";
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
  }
  return date.toISOString().replace("T", " ").replace(/\.\d+Z$/, "Z");
}

export function shortCommit(value: string | null | undefined): string {
  if (!value) {
    return "—";
  }
  return value.slice(0, 7);
}

export function truncateMiddle(value: string, head = 14, tail = 8): string {
  if (value.length <= head + tail + 1) {
    return value;
  }
  return `${value.slice(0, head)}…${value.slice(-tail)}`;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    const chunk = bytes.subarray(offset, Math.min(offset + chunkSize, bytes.length));
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary);
}

export function base64ToBytes(value: string): Uint8Array {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes;
}

export function textToBase64(value: string): string {
  return bytesToBase64(new TextEncoder().encode(value));
}

export function benchmarkProvenance(
  result: PqcBenchmarkResult,
  chartLabel: string,
): DataProvenanceFooterProps {
  const { request, env } = result;
  const profile = request.profile;
  const requestedIterations = request.iterations;
  const warmup = request.warmup;
  const maxDepth = request.max_depth;
  const envTimestamp = env.timestamp ?? "—";
  // The API reports the iterations actually measured per operation. Slow suites can be
  // capped below the requested count, so provenance n is the largest measured sample count
  // rather than the requested value.
  const measuredIterations = result.suites.flatMap((suite) =>
    [suite.timings.keygen, suite.timings.sign, suite.timings.verify].map((stats) => stats.iterations),
  );
  const n =
    measuredIterations.length > 0
      ? Math.max(...measuredIterations)
      : requestedIterations;
  const capped = measuredIterations.some((iterations) => iterations < requestedIterations);
  const sourceParts = [
    "POST /pqc/benchmark",
    chartLabel,
    `${profile} profile`,
    `iter requested ${requestedIterations}${capped ? " (slow suites capped by API)" : ""}`,
    `warmup ${warmup}`,
    `depth ≤ ${maxDepth}`,
    env.pqc_backend ? `${env.pqc_backend}${env.liboqs_version ? ` ${env.liboqs_version}` : ""}` : null,
    `env ${envTimestamp}`,
  ].filter((part): part is string => Boolean(part));
  return {
    runId: result.benchmark_id,
    seeds: request.seed,
    n,
    commit: env.git_commit ?? null,
    simulated: env.simulated,
    generatedAt: result.generated_at,
    source: sourceParts.join(" · "),
  };
}

export interface KemBreakdownRow {
  key: string;
  label: string;
  bytes: number;
  color: string;
}

export interface KemBreakdown {
  rows: KemBreakdownRow[];
  reportedTotal: number;
  blobBytes: number;
  overheadBytes: number;
}

export function buildKemBreakdown(response: {
  x25519_share_bytes: number;
  mlkem_ciphertext_bytes: number;
  aead_ciphertext_bytes: number;
  blob_bytes: number;
}): KemBreakdown {
  const rows: KemBreakdownRow[] = [
    {
      key: "x25519",
      label: "X25519 ephemeral share",
      bytes: response.x25519_share_bytes,
      color: "var(--chart-1)",
    },
    {
      key: "mlkem",
      label: "ML-KEM-768 ciphertext",
      bytes: response.mlkem_ciphertext_bytes,
      color: "var(--chart-2)",
    },
    {
      key: "aead",
      label: "AES-256-GCM ciphertext + tag",
      bytes: response.aead_ciphertext_bytes,
      color: "var(--chart-3)",
    },
  ];
  const reportedTotal = rows.reduce((total, row) => total + row.bytes, 0);
  const overheadBytes = Math.max(0, response.blob_bytes - reportedTotal);
  if (overheadBytes > 0) {
    rows.push({
      key: "overhead",
      label: "Envelope framing, magic & nonce",
      bytes: overheadBytes,
      color: "var(--cat-8)",
    });
  }
  return {
    rows,
    reportedTotal,
    blobBytes: response.blob_bytes,
    overheadBytes,
  };
}
