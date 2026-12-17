import { ApiError } from "@/api/client";

export type CaveatDisplayValue = string | number | boolean | null | undefined | object;

function trimNumeric(value: number): string {
  if (Object.is(value, -0)) {
    return "0";
  }
  return value.toLocaleString("en-US", {
    useGrouping: false,
    maximumFractionDigits: 4,
  });
}

/**
 * Inspector timestamps are simulated seconds reported by the adapter, not
 * Unix epoch times. Never format them as wall-clock dates.
 */
export function formatSimSeconds(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) {
    return "—";
  }
  return `${trimNumeric(value)} s`;
}

export function formatSimWindow(
  notBefore: number | null | undefined,
  expiresAt: number | null | undefined,
): string {
  const hasStart = typeof notBefore === "number" && Number.isFinite(notBefore);
  const hasEnd = typeof expiresAt === "number" && Number.isFinite(expiresAt);
  if (hasStart && hasEnd) {
    const delta = (expiresAt as number) - (notBefore as number);
    if (delta < 0) {
      return `inverted: expires before not_before (${formatSimSeconds(delta)})`;
    }
    return `window ${formatSimSeconds(delta)}`;
  }
  if (hasStart) {
    return `not before ${formatSimSeconds(notBefore)}; no expiry reported`;
  }
  if (hasEnd) {
    return `expires at ${formatSimSeconds(expiresAt)}; no not_before reported`;
  }
  return "no expiry timestamps reported";
}

export function formatByteSize(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes) || bytes < 0) {
    return "—";
  }
  return `${Math.trunc(bytes).toLocaleString("en-US")} B`;
}

export function truncateHash(hash: string, head = 8, tail = 6): string {
  if (hash.length <= head + tail + 1) {
    return hash;
  }
  return `${hash.slice(0, head)}…${hash.slice(-tail)}`;
}

export function formatCaveatValue(value: CaveatDisplayValue): string {
  if (value === undefined) {
    return "—";
  }
  if (value === null) {
    return "null";
  }
  if (typeof value === "string") {
    return value;
  }
  if (typeof value === "number" || typeof value === "boolean") {
    return String(value);
  }
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

export function formatHexLines(hex: string, bytesPerLine = 16): string[] {
  const clean = hex.replace(/\s+/g, "").toLowerCase();
  if (clean.length === 0) {
    return [];
  }
  const lines: string[] = [];
  for (let offset = 0; offset < clean.length; offset += bytesPerLine * 2) {
    const chunk = clean.slice(offset, offset + bytesPerLine * 2);
    const pairs = chunk.match(/.{1,2}/g) ?? [];
    const address = (offset / 2).toString(16).padStart(4, "0");
    lines.push(`${address}  ${pairs.join(" ")}`);
  }
  return lines;
}

export function prettyPrintJson(value: unknown): string {
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

export function validateTokenInput(system: string, token: string): string[] {
  const errors: string[] = [];
  if (system.trim().length === 0) {
    errors.push("Choose a protocol system.");
  }
  if (token.trim().length === 0) {
    errors.push("Paste or upload a base64 token to inspect.");
  }
  return errors;
}

export function inspectionErrorTitle(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.status === 404) {
      return "Protocol system not found (404)";
    }
    if (error.status === 422) {
      return "Inspection request rejected (422)";
    }
    if (error.status === 0) {
      return "API unreachable";
    }
    return `Inspection failed (${error.status})`;
  }
  return "Inspection failed";
}

export async function copyTextToClipboard(text: string): Promise<boolean> {
  try {
    if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fall through to the legacy path below.
  }
  try {
    if (typeof document === "undefined") {
      return false;
    }
    const textarea = document.createElement("textarea");
    textarea.value = text;
    textarea.setAttribute("readonly", "");
    textarea.style.position = "fixed";
    textarea.style.opacity = "0";
    document.body.appendChild(textarea);
    textarea.select();
    const ok = typeof document.execCommand === "function" ? document.execCommand("copy") : false;
    document.body.removeChild(textarea);
    return ok;
  } catch {
    return false;
  }
}
