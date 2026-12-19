export type TokenInputEncoding = "base64" | "base64url" | "raw-json";

export interface NormalizedTokenInput {
  /** Standard padded base64 string ready for POST /tokens/inspect. */
  tokenB64: string;
  encoding: TokenInputEncoding;
  notes: string[];
}

export type NormalizeTokenResult =
  | { ok: true; value: NormalizedTokenInput }
  | { ok: false; errors: string[] };

const BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;
const BASE64URL_RE = /^[A-Za-z0-9_-]+={0,2}$/;

function encodeUtf8ToBase64(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let binary = "";
  const chunkSize = 0x8000;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    const chunk = bytes.subarray(offset, offset + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary);
}

function padBase64(value: string): string | null {
  const remainder = value.length % 4;
  if (remainder === 1) {
    return null;
  }
  if (remainder === 0) {
    return value;
  }
  return value + "=".repeat(4 - remainder);
}

/**
 * Normalize user token input into standard padded base64 for POST /tokens/inspect.
 * Accepts standard base64 (with optional wrapping whitespace), base64url, a
 * data URL prefix, or raw JSON text (encoded as UTF-8 bytes). Never decodes or
 * interprets the token contents; the API adapter does that.
 */
export function normalizeTokenInput(raw: string): NormalizeTokenResult {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return { ok: false, errors: ["Paste a token to inspect."] };
  }

  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      JSON.parse(trimmed);
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      return { ok: false, errors: [`Raw JSON input is not valid JSON: ${detail}`] };
    }
    return {
      ok: true,
      value: {
        tokenB64: encodeUtf8ToBase64(trimmed),
        encoding: "raw-json",
        notes: ["Input looked like raw JSON/text; encoded as UTF-8 bytes to base64 before POST /tokens/inspect."],
      },
    };
  }

  let compact = trimmed;
  const notes: string[] = [];
  const dataUrlMatch = /^data:[^,]*;base64,(.+)$/is.exec(compact);
  if (dataUrlMatch?.[1]) {
    compact = dataUrlMatch[1];
    notes.push("Stripped a base64 data URL prefix.");
  }
  const whitespaceRemoved = /\s/.test(compact);
  if (whitespaceRemoved) {
    compact = compact.replace(/\s+/g, "");
    notes.push("Removed whitespace from base64 input.");
  }
  if (compact.length === 0) {
    return { ok: false, errors: ["Paste a token to inspect."] };
  }

  const isUrlAlphabet = /[-_]/.test(compact);
  const pattern = isUrlAlphabet ? BASE64URL_RE : BASE64_RE;
  if (!pattern.test(compact)) {
    return {
      ok: false,
      errors: [
        "Not a recognized token encoding. Expected standard base64, base64url, or a raw JSON object/array.",
      ],
    };
  }

  let standard = isUrlAlphabet ? compact.replace(/-/g, "+").replace(/_/g, "/") : compact;
  if (isUrlAlphabet) {
    notes.push("Converted base64url characters '-' and '_' to standard base64 '+' and '/'.");
  }
  const unpadded = standard.replace(/=+$/, "");
  const padded = padBase64(unpadded);
  if (padded === null) {
    return {
      ok: false,
      errors: [
        "Base64 length is invalid (length mod 4 = 1). The token may be truncated or malformed.",
      ],
    };
  }
  if (padded !== compact) {
    if (padded.length !== compact.length) {
      notes.push("Added missing base64 '=' padding.");
    }
    standard = padded;
  }
  if (standard.includes("=") && !/=+$/.test(standard)) {
    return { ok: false, errors: ["Base64 padding only valid at the end of the token."] };
  }

  return {
    ok: true,
    value: {
      tokenB64: standard,
      encoding: isUrlAlphabet ? "base64url" : "base64",
      notes,
    },
  };
}

export function encodingLabel(encoding: TokenInputEncoding): string {
  if (encoding === "base64url") {
    return "base64url";
  }
  if (encoding === "raw-json") {
    return "raw JSON (UTF-8 → base64)";
  }
  return "base64";
}
