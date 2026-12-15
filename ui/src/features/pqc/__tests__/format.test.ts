import { describe, expect, it } from "vitest";

import {
  base64ToBytes,
  benchmarkProvenance,
  buildKemBreakdown,
  bytesToBase64,
  formatBytes,
  formatBytesCompact,
  formatDurationNs,
  formatMs,
  formatRate,
  formatTimestamp,
  nsToMs,
  shortCommit,
  textToBase64,
  truncateMiddle,
} from "../format";
import { makeBenchmarkResult, makeEnvInfo } from "./helpers";

describe("pqc format helpers", () => {
  it("formats byte counts and dash for missing values", () => {
    expect(formatBytes(1312)).toBe("1,312 B");
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(null)).toBe("—");
    expect(formatBytes(undefined)).toBe("—");
    expect(formatBytes(Number.NaN)).toBe("—");
    expect(formatBytesCompact(999)).toBe("999 B");
    expect(formatBytesCompact(1_500)).toBe("1.5 kB");
    expect(formatBytesCompact(2_500_000)).toBe("2.5 MB");
    expect(formatBytesCompact(Number.NaN)).toBe("—");
  });

  it("formats nanosecond and millisecond durations", () => {
    expect(formatDurationNs(500)).toBe("500.0 ns");
    expect(formatDurationNs(1_500)).toBe("1.50 µs");
    expect(formatDurationNs(2_500_000)).toBe("2.500 ms");
    expect(formatDurationNs(2_000_000_000)).toBe("2.000 s");
    expect(formatDurationNs(null)).toBe("—");
    expect(formatDurationNs(undefined)).toBe("—");

    expect(nsToMs(2_500_000)).toBeCloseTo(2.5);
    expect(nsToMs(null)).toBeNull();
    expect(formatMs(0.0005)).toBe("0.50 µs");
    expect(formatMs(0.5)).toBe("500 µs");
    expect(formatMs(2.5)).toBe("2.500 ms");
    expect(formatMs(null)).toBe("—");
  });

  it("formats rates, timestamps, commits and truncated tokens", () => {
    expect(formatRate(1234.6)).toBe("1,235/s");
    expect(formatRate(null)).toBe("—");
    expect(formatTimestamp("2026-12-26T10:00:00.123Z")).toBe("2026-12-26 10:00:00Z");
    expect(formatTimestamp("not-a-date")).toBe("not-a-date");
    expect(formatTimestamp(null)).toBe("—");
    expect(shortCommit("abc1234567890")).toBe("abc1234");
    expect(shortCommit(null)).toBe("—");
    expect(truncateMiddle("abcdefghijklmnopqrstuvwxyz", 4, 4)).toBe("abcd…wxyz");
    expect(truncateMiddle("short", 4, 4)).toBe("short");
  });

  it("round-trips UTF-8 text and arbitrary bytes through base64", () => {
    expect(textToBase64("hi")).toBe("aGk=");
    expect(new TextDecoder().decode(base64ToBytes("aGk="))).toBe("hi");
    const bytes = new Uint8Array([0, 1, 127, 128, 255]);
    expect(Array.from(base64ToBytes(bytesToBase64(bytes)))).toEqual(Array.from(bytes));
    expect(() => base64ToBytes("***")).toThrow();
  });
});

describe("buildKemBreakdown", () => {
  it("uses API byte counts and derives overhead as the remaining blob bytes", () => {
    const breakdown = buildKemBreakdown({
      x25519_share_bytes: 32,
      mlkem_ciphertext_bytes: 1088,
      aead_ciphertext_bytes: 46,
      blob_bytes: 1200,
    });
    expect(breakdown.reportedTotal).toBe(1166);
    expect(breakdown.overheadBytes).toBe(34);
    expect(breakdown.rows.map((row) => row.key)).toEqual([
      "x25519",
      "mlkem",
      "aead",
      "overhead",
    ]);
    expect(breakdown.rows.find((row) => row.key === "overhead")?.bytes).toBe(34);
    // The overhead swatch must reference a CSS custom property that exists in index.css.
    expect(breakdown.rows.find((row) => row.key === "overhead")?.color).toBe("var(--cat-8)");
  });

  it("omits the overhead row when the reported parts fill the blob", () => {
    const breakdown = buildKemBreakdown({
      x25519_share_bytes: 32,
      mlkem_ciphertext_bytes: 1088,
      aead_ciphertext_bytes: 46,
      blob_bytes: 1166,
    });
    expect(breakdown.overheadBytes).toBe(0);
    expect(breakdown.rows).toHaveLength(3);
  });

  it("never reports negative overhead when the blob is smaller than the parts", () => {
    const breakdown = buildKemBreakdown({
      x25519_share_bytes: 32,
      mlkem_ciphertext_bytes: 1088,
      aead_ciphertext_bytes: 46,
      blob_bytes: 100,
    });
    expect(breakdown.overheadBytes).toBe(0);
    expect(breakdown.rows.some((row) => row.key === "overhead")).toBe(false);
  });
});

describe("benchmarkProvenance", () => {
  it("maps the API result fields into the provenance footer without inventing a run id", () => {
    const result = makeBenchmarkResult();
    const provenance = benchmarkProvenance(result, "size comparison");
    expect(provenance.runId).toBe("pqc-test-20261226T100000Z-abc12345");
    expect(provenance.seeds).toBe(7);
    expect(provenance.n).toBe(25);
    expect(provenance.commit).toBe("abc1234567890abcdef");
    expect(provenance.simulated).toBe(true);
    expect(provenance.generatedAt).toBe("2026-12-26T10:00:00Z");
    expect(provenance.source).toContain("POST /pqc/benchmark");
    expect(provenance.source).toContain("size comparison");
    expect(provenance.source).toContain("host profile");
    expect(provenance.source).toContain("iter requested 25");
    expect(provenance.source).not.toContain("capped");
    expect(provenance.source).toContain("warmup 3");
    expect(provenance.source).toContain("depth ≤ 8");
    expect(provenance.source).toContain("liboqs 0.17.0");
    expect(provenance.source).toContain("env 2026-12-26T10:00:00Z");
  });

  it("reports measured iterations and flags capped slow suites", () => {
    const base = makeBenchmarkResult();
    const capped = makeBenchmarkResult({
      request: { ...base.request, iterations: 1000, warmup: 50, profile: "edge" },
      suites: base.suites.map((suite) => ({
        ...suite,
        timings: {
          keygen: { ...suite.timings.keygen, iterations: 25 },
          sign: { ...suite.timings.sign, iterations: 25 },
          verify: { ...suite.timings.verify, iterations: 25 },
        },
      })),
    });
    const provenance = benchmarkProvenance(capped, "timing comparison");
    expect(provenance.n).toBe(25);
    expect(provenance.source).toContain("edge profile");
    expect(provenance.source).toContain("iter requested 1000 (slow suites capped by API)");
    expect(provenance.source).toContain("warmup 50");
  });

  it("falls back to requested iterations only when the result has no suites", () => {
    const provenance = benchmarkProvenance(
      makeBenchmarkResult({
        suites: [],
        env: makeEnvInfo({ git_commit: null, pqc_backend: null, liboqs_version: null }),
      }),
      "empty",
    );
    expect(provenance.n).toBe(25);
    expect(provenance.commit).toBeNull();
    expect(provenance.source).not.toContain("undefined");
    expect(provenance.source).not.toContain("null");
  });
});
