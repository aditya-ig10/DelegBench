import type { JsonValue } from "./replay-attempt";

export const MAX_BYTE_DIFF_SCAN = 200_000;
export const MAX_JSON_DIFF_CHANGES = 200;
const MAX_JSON_DIFF_DEPTH = 32;

export interface JsonFieldChange {
  path: string;
  change: "added" | "removed" | "changed";
  original: JsonValue | undefined;
  mutated: JsonValue | undefined;
}

export interface TokenMaterialDiff {
  originalDecoded: boolean;
  mutatedDecoded: boolean;
  originalBytes: number | null;
  mutatedBytes: number | null;
  sizeDelta: number | null;
  /** Changed byte count within the scanned prefix; null when either side failed to decode. */
  changedBytes: number | null;
  /** 0-based offset of the first differing byte within the scanned prefix. */
  firstChangedOffset: number | null;
  /** True only when full comparison found no differences. */
  identical: boolean | null;
  byteScanTruncated: boolean;
  jsonAvailable: boolean;
  jsonChanges: JsonFieldChange[];
  jsonTruncated: boolean;
}

/**
 * Decode standard base64 (also tolerates base64url alphabet and whitespace)
 * into bytes. Returns null for malformed base64. An empty string decodes to
 * zero bytes because it is a valid encoding of the empty byte string.
 */
export function decodeBase64Bytes(tokenB64: string): Uint8Array | null {
  const compact = tokenB64.replace(/\s+/g, "");
  if (compact.length === 0) {
    return new Uint8Array(0);
  }
  if (!/^[A-Za-z0-9+/_-]+={0,2}$/.test(compact)) {
    return null;
  }
  let standard = compact.replace(/-/g, "+").replace(/_/g, "/");
  const remainder = standard.length % 4;
  if (remainder === 1) {
    return null;
  }
  if (remainder > 1) {
    standard += "=".repeat(4 - remainder);
  }
  try {
    const binary = atob(standard);
    const bytes = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index += 1) {
      bytes[index] = binary.charCodeAt(index);
    }
    return bytes;
  } catch {
    return null;
  }
}

function isPlainObject(value: unknown): value is Record<string, JsonValue> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function joinJsonPath(parent: string, key: string | number): string {
  if (typeof key === "number") {
    return `${parent}[${key}]`;
  }
  if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(key)) {
    return `${parent}.${key}`;
  }
  return `${parent}[${JSON.stringify(key)}]`;
}

function samePrimitive(left: JsonValue, right: JsonValue): boolean {
  return left === right || (Number.isNaN(left) && Number.isNaN(right));
}

interface JsonDiffState {
  changes: JsonFieldChange[];
  truncated: boolean;
}

function collectJsonChanges(
  original: JsonValue | undefined,
  mutated: JsonValue | undefined,
  path: string,
  depth: number,
  state: JsonDiffState,
): void {
  if (state.changes.length >= MAX_JSON_DIFF_CHANGES || state.truncated) {
    state.truncated = true;
    return;
  }
  if (depth > MAX_JSON_DIFF_DEPTH) {
    state.truncated = true;
    return;
  }
  if (original === undefined && mutated === undefined) {
    return;
  }
  if (original === undefined) {
    state.changes.push({ path, change: "added", original: undefined, mutated });
    return;
  }
  if (mutated === undefined) {
    state.changes.push({ path, change: "removed", original, mutated: undefined });
    return;
  }
  if (isPlainObject(original) && isPlainObject(mutated)) {
    const keys = Array.from(new Set([...Object.keys(original), ...Object.keys(mutated)])).sort();
    for (const key of keys) {
      collectJsonChanges(
        original[key],
        mutated[key],
        joinJsonPath(path, key),
        depth + 1,
        state,
      );
      if (state.truncated) {
        return;
      }
    }
    return;
  }
  if (Array.isArray(original) && Array.isArray(mutated)) {
    const length = Math.max(original.length, mutated.length);
    for (let index = 0; index < length; index += 1) {
      collectJsonChanges(
        index < original.length ? original[index] : undefined,
        index < mutated.length ? mutated[index] : undefined,
        joinJsonPath(path, index),
        depth + 1,
        state,
      );
      if (state.truncated) {
        return;
      }
    }
    return;
  }
  if (Array.isArray(original) || Array.isArray(mutated) || isPlainObject(original) || isPlainObject(mutated)) {
    // Different structural types: record the container values wholesale.
    if (JSON.stringify(original) !== JSON.stringify(mutated)) {
      state.changes.push({ path, change: "changed", original, mutated });
    }
    return;
  }
  if (!samePrimitive(original, mutated)) {
    state.changes.push({ path, change: "changed", original, mutated });
  }
}

function parseJsonBytes(bytes: Uint8Array): { ok: true; value: JsonValue } | { ok: false } {
  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    return { ok: true, value: JSON.parse(text) as JsonValue };
  } catch {
    return { ok: false };
  }
}

export function diffJsonValues(
  original: JsonValue,
  mutated: JsonValue,
): { changes: JsonFieldChange[]; truncated: boolean } {
  const state: JsonDiffState = { changes: [], truncated: false };
  collectJsonChanges(original, mutated, "$", 0, state);
  return { changes: state.changes, truncated: state.truncated };
}

function byteLengthText(bytes: number | null): string {
  return bytes === null ? "unavailable" : `${bytes.toLocaleString("en-US")} B`;
}

export function describeTokenSizeDelta(diff: TokenMaterialDiff): string {
  if (diff.originalBytes === null || diff.mutatedBytes === null) {
    const mutated = byteLengthText(diff.mutatedBytes);
    return `original unavailable · mutated ${mutated}`;
  }
  const delta = diff.mutatedBytes - diff.originalBytes;
  const sign = delta >= 0 ? "+" : "";
  return `${diff.originalBytes.toLocaleString("en-US")} B → ${diff.mutatedBytes.toLocaleString("en-US")} B (${sign}${delta.toLocaleString("en-US")} B)`;
}

export function diffTokenMaterial(
  originalTokenB64: string,
  mutatedTokenB64: string,
): TokenMaterialDiff {
  const original = decodeBase64Bytes(originalTokenB64);
  const mutated = decodeBase64Bytes(mutatedTokenB64);
  const originalBytes = original ? original.length : null;
  const mutatedBytes = mutated ? mutated.length : null;
  const sizeDelta =
    originalBytes !== null && mutatedBytes !== null ? mutatedBytes - originalBytes : null;

  let changedBytes: number | null = null;
  let firstChangedOffset: number | null = null;
  let identical: boolean | null = null;
  let byteScanTruncated = false;

  if (original && mutated) {
    const minLength = Math.min(original.length, mutated.length);
    const scanLimit = Math.min(minLength, MAX_BYTE_DIFF_SCAN);
    let changed = 0;
    for (let index = 0; index < scanLimit; index += 1) {
      if (original[index] !== mutated[index]) {
        changed += 1;
        if (firstChangedOffset === null) {
          firstChangedOffset = index;
        }
      }
    }
    byteScanTruncated = minLength > scanLimit;
    changedBytes = changed;
    if (original.length !== mutated.length) {
      identical = false;
    } else if (changed > 0) {
      identical = false;
    } else if (byteScanTruncated) {
      // Beyond the scanned prefix we did not check; never claim identity.
      identical = null;
    } else {
      identical = true;
    }
  }

  let jsonAvailable = false;
  let jsonChanges: JsonFieldChange[] = [];
  let jsonTruncated = false;
  if (original && mutated) {
    const originalJson = parseJsonBytes(original);
    const mutatedJson = parseJsonBytes(mutated);
    if (originalJson.ok && mutatedJson.ok) {
      jsonAvailable = true;
      const { changes, truncated } = diffJsonValues(originalJson.value, mutatedJson.value);
      jsonChanges = changes;
      jsonTruncated = truncated;
    }
  }

  return {
    originalDecoded: original !== null,
    mutatedDecoded: mutated !== null,
    originalBytes,
    mutatedBytes,
    sizeDelta,
    changedBytes,
    firstChangedOffset,
    identical,
    byteScanTruncated,
    jsonAvailable,
    jsonChanges,
    jsonTruncated,
  };
}

export const MAX_VISUAL_DIFF_BYTES = 512;

export interface ByteDiffSegment {
  /** 0-based byte offset from the start of the token. */
  offset: number;
  /** Two-digit lowercase hex byte, or null when that side is shorter. */
  original: string | null;
  mutated: string | null;
  changed: boolean;
}

export interface ByteDiffView {
  segments: ByteDiffSegment[];
  totalBytes: number;
  truncated: boolean;
}

/**
 * Per-byte visual diff of the decoded token material. Returns null when either
 * token fails to decode as base64. Missing bytes on either side count as changes.
 */
export function diffByteSegments(
  originalTokenB64: string,
  mutatedTokenB64: string,
  options: { maxBytes?: number } = {},
): ByteDiffView | null {
  const original = decodeBase64Bytes(originalTokenB64);
  const mutated = decodeBase64Bytes(mutatedTokenB64);
  if (!original || !mutated) {
    return null;
  }
  const requested = options.maxBytes ?? MAX_VISUAL_DIFF_BYTES;
  const limit = Number.isFinite(requested) ? Math.max(0, Math.trunc(requested)) : MAX_VISUAL_DIFF_BYTES;
  const totalBytes = Math.max(original.length, mutated.length);
  const end = Math.min(totalBytes, limit);
  const segments: ByteDiffSegment[] = [];
  const hex = (value: number | undefined): string | null =>
    value === undefined ? null : value.toString(16).padStart(2, "0");
  for (let offset = 0; offset < end; offset += 1) {
    const left = offset < original.length ? original[offset] : undefined;
    const right = offset < mutated.length ? mutated[offset] : undefined;
    segments.push({
      offset,
      original: hex(left),
      mutated: hex(right),
      changed: left !== right,
    });
  }
  return { segments, totalBytes, truncated: totalBytes > end };
}
