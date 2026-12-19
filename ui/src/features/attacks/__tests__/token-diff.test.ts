import { describe, expect, it } from "vitest";

import {
  decodeBase64Bytes,
  describeTokenSizeDelta,
  diffByteSegments,
  diffTokenMaterial,
} from "../token-diff";

function b64(text: string): string {
  return btoa(text);
}

describe("decodeBase64Bytes", () => {
  it("decodes standard and base64url input with optional whitespace", () => {
    expect(Array.from(decodeBase64Bytes("YQ==") ?? [])).toEqual([97]);
    expect(Array.from(decodeBase64Bytes("YQ") ?? [])).toEqual([97]);
    expect(Array.from(decodeBase64Bytes("-_8") ?? [])).toEqual([251, 255]);
    expect(Array.from(decodeBase64Bytes(" YQ== \n") ?? [])).toEqual([97]);
    expect(Array.from(decodeBase64Bytes("") ?? [])).toEqual([]);
  });

  it("returns null for malformed base64", () => {
    expect(decodeBase64Bytes("***")).toBeNull();
    expect(decodeBase64Bytes("A")).toBeNull();
  });
});

describe("diffTokenMaterial", () => {
  it("reports size delta and byte-identical tokens", () => {
    const token = b64("abcdef");
    const diff = diffTokenMaterial(token, token);
    expect(diff.originalBytes).toBe(6);
    expect(diff.mutatedBytes).toBe(6);
    expect(diff.sizeDelta).toBe(0);
    expect(diff.changedBytes).toBe(0);
    expect(diff.firstChangedOffset).toBeNull();
    expect(diff.identical).toBe(true);
    expect(describeTokenSizeDelta(diff)).toBe("6 B → 6 B (+0 B)");
  });

  it("detects a changed byte and JSON field diff", () => {
    const diff = diffTokenMaterial(b64('{"a":1,"b":"x"}'), b64('{"a":2,"b":"x"}'));
    expect(diff.originalDecoded).toBe(true);
    expect(diff.mutatedDecoded).toBe(true);
    expect(diff.identical).toBe(false);
    expect(diff.changedBytes).toBeGreaterThan(0);
    expect(diff.firstChangedOffset).not.toBeNull();
    expect(diff.jsonAvailable).toBe(true);
    expect(diff.jsonChanges).toEqual([
      { path: "$.a", change: "changed", original: 1, mutated: 2 },
    ]);
  });

  it("reports JSON changes as added/removed when fields differ structurally", () => {
    const diff = diffTokenMaterial(b64('{"a":1}'), b64('{"a":1,"b":true}'));
    expect(diff.jsonChanges).toEqual([
      { path: "$.b", change: "added", original: undefined, mutated: true },
    ]);
  });

  it("handles size growth and undecodable input without claiming identity", () => {
    const grown = diffTokenMaterial(b64("abc"), b64("abcdef"));
    expect(grown.sizeDelta).toBe(3);
    expect(grown.identical).toBe(false);
    expect(describeTokenSizeDelta(grown)).toBe("3 B → 6 B (+3 B)");

    const bad = diffTokenMaterial("***", b64("abc"));
    expect(bad.originalDecoded).toBe(false);
    expect(bad.mutatedDecoded).toBe(true);
    expect(bad.originalBytes).toBeNull();
    expect(bad.mutatedBytes).toBe(3);
    expect(bad.identical).toBeNull();
    expect(bad.jsonAvailable).toBe(false);
    expect(describeTokenSizeDelta(bad)).toBe("original unavailable · mutated 3 B");
  });

  it("only exposes JSON diff when both sides parse as JSON", () => {
    const diff = diffTokenMaterial(b64("plain text"), b64("plain text"));
    expect(diff.identical).toBe(true);
    expect(diff.jsonAvailable).toBe(false);
    expect(diff.jsonChanges).toEqual([]);
  });
});

describe("diffByteSegments", () => {
  it("marks changed offsets and respects the visual cap", () => {
    const view = diffByteSegments(b64("abcdef"), b64("abXdef"));
    expect(view).not.toBeNull();
    expect(view?.totalBytes).toBe(6);
    expect(view?.truncated).toBe(false);
    expect(view?.segments.map((segment) => segment.changed)).toEqual([
      false,
      false,
      true,
      false,
      false,
      false,
    ]);
    const changed = view?.segments.find((segment) => segment.changed);
    expect(changed).toMatchObject({ offset: 2, original: "63", mutated: "58", changed: true });

    const capped = diffByteSegments(b64("abcdef"), b64("abcdef"), { maxBytes: 3 });
    expect(capped?.segments).toHaveLength(3);
    expect(capped?.truncated).toBe(true);
    expect(capped?.totalBytes).toBe(6);
  });

  it("treats bytes missing on one side as changes", () => {
    const view = diffByteSegments(b64("abc"), b64("abcd"));
    expect(view?.segments).toHaveLength(4);
    expect(view?.segments[3]).toMatchObject({ offset: 3, original: null, mutated: "64", changed: true });
  });

  it("returns null when either side fails to decode", () => {
    expect(diffByteSegments("***", b64("abc"))).toBeNull();
    expect(diffByteSegments(b64("abc"), "***")).toBeNull();
  });
});
