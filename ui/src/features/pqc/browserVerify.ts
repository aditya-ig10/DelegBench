import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";

import { base64ToBytes } from "./format";
import type { PqcComponentKey, SignatureComponent } from "./types";

export type ComponentHalf = "pq" | "classical";
export type ComponentStatus = "verified" | "failed" | "unavailable" | "skipped";
export type OverallStatus = "verified" | "failed" | "incomplete" | "unavailable";
export type TamperTarget = "none" | "message" | "signature";

export interface BrowserVerifyToggles {
  pqEnabled: boolean;
  classicalEnabled: boolean;
}

interface NobleVerifier {
  verify(
    signature: Uint8Array,
    message: Uint8Array,
    publicKey: Uint8Array,
    options?: { context?: Uint8Array },
  ): boolean;
}

export interface BrowserVerifyCheck {
  algorithm: string;
  half: ComponentHalf;
  status: ComponentStatus;
  detail: string;
}

export interface BrowserVerifyRequest {
  suiteId: string;
  domainTag: string;
  signedMessageB64: string;
  signatureB64: string;
  signatureComponents?: SignatureComponent[];
  keygenComponents?: PqcComponentKey[];
  publicKeyB64?: string | null;
  toggles?: Partial<BrowserVerifyToggles>;
  tamper?: TamperTarget;
}

export interface BrowserVerifyResult {
  overall: OverallStatus;
  summary: string;
  checks: BrowserVerifyCheck[];
  hybrid: boolean;
  structureOk: boolean;
  structureDetail: string;
  tampered: { target: "message" | "signature"; offset: number } | null;
  toggles: BrowserVerifyToggles;
}

const NOBLE_ALGORITHM_NAMES = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s"];

export const ED25519_UNAVAILABLE_DETAIL =
  "No Ed25519 verifier is available in this browser bundle: the installed @noble/post-quantum exposes ML-DSA, ML-KEM and SLH-DSA only, and @noble/curves is not installed. DelegBench does not hand-roll Ed25519, so the classical half is not verified client-side.";

function normalizeAlgorithm(algorithm: string): string {
  return algorithm.toLowerCase().replace(/[^a-z0-9]/g, "");
}

export function resolvePqVerifier(algorithm: string): NobleVerifier | null {
  switch (normalizeAlgorithm(algorithm)) {
    case "mldsa44":
      return ml_dsa44;
    case "mldsa65":
      return ml_dsa65;
    case "mldsa87":
      return ml_dsa87;
    case "slhdsapuresha2128s":
    case "slhdsasha2128s":
      return slh_dsa_sha2_128s;
    default:
      return null;
  }
}

export function algorithmHalf(algorithm: string): ComponentHalf {
  const normalized = normalizeAlgorithm(algorithm);
  if (
    normalized.includes("ed25519") ||
    normalized.includes("eddsa") ||
    normalized.includes("ecdsa")
  ) {
    return "classical";
  }
  return "pq";
}

export function suiteAlgorithmFallback(suiteId: string): string | null {
  switch (suiteId) {
    case "ed25519":
      return "Ed25519";
    case "mldsa44":
      return "ML-DSA-44";
    case "mldsa65":
      return "ML-DSA-65";
    case "mldsa87":
      return "ML-DSA-87";
    case "slhdsa-sha2-128s":
      return "SLH_DSA_PURE_SHA2_128S";
    default:
      return null;
  }
}

export function isHybridSuite(
  suiteId: string,
  components: readonly { algorithm: string }[] = [],
): boolean {
  if (suiteId === "hybrid-ed25519-mldsa65") {
    return true;
  }
  if (components.length === 0) {
    return false;
  }
  const halves = new Set(components.map((component) => algorithmHalf(component.algorithm)));
  return halves.has("pq") && halves.has("classical");
}

export function decodeLengthPrefixedComponents(
  blob: Uint8Array,
  expectedCount: number,
): Uint8Array[] | null {
  if (expectedCount < 0) {
    return null;
  }
  const parts: Uint8Array[] = [];
  let offset = 0;
  for (let index = 0; index < expectedCount; index += 1) {
    if (offset + 4 > blob.length) {
      return null;
    }
    const length =
      ((blob[offset] << 24) |
        (blob[offset + 1] << 16) |
        (blob[offset + 2] << 8) |
        blob[offset + 3]) >>>
      0;
    offset += 4;
    if (offset + length > blob.length) {
      return null;
    }
    parts.push(blob.slice(offset, offset + length));
    offset += length;
  }
  if (offset !== blob.length) {
    return null;
  }
  return parts;
}

export function flipLastByte(bytes: Uint8Array): { bytes: Uint8Array; offset: number } | null {
  if (bytes.length === 0) {
    return null;
  }
  const copy = bytes.slice();
  const offset = copy.length - 1;
  copy[offset] = copy[offset]! ^ 0x01;
  return { bytes: copy, offset };
}

function decodeOrNull(value: string): Uint8Array | null {
  try {
    return base64ToBytes(value);
  } catch {
    return null;
  }
}

function findPublicKeyBytes(
  algorithm: string,
  index: number,
  keygenComponents: PqcComponentKey[],
  signatureComponents: SignatureComponent[],
  publicKeyB64: string | null,
  hybrid: boolean,
): Uint8Array | null {
  const normalized = normalizeAlgorithm(algorithm);
  const keygenMatch =
    keygenComponents.find((component) => normalizeAlgorithm(component.algorithm) === normalized) ??
    keygenComponents[index];
  if (hybrid) {
    if (keygenMatch) {
      return decodeOrNull(keygenMatch.public_key_b64);
    }
    const signatureMatch = signatureComponents[index]?.public_key_b64;
    return signatureMatch ? decodeOrNull(signatureMatch) : null;
  }
  if (publicKeyB64) {
    return decodeOrNull(publicKeyB64);
  }
  if (keygenMatch) {
    return decodeOrNull(keygenMatch.public_key_b64);
  }
  const signatureMatch = signatureComponents[index]?.public_key_b64;
  return signatureMatch ? decodeOrNull(signatureMatch) : null;
}

export function verifySignedMessage(request: BrowserVerifyRequest): BrowserVerifyResult {
  const toggles: BrowserVerifyToggles = {
    pqEnabled: request.toggles?.pqEnabled ?? true,
    classicalEnabled: request.toggles?.classicalEnabled ?? true,
  };
  const tamper = request.tamper ?? "none";
  const signatureComponents = request.signatureComponents ?? [];
  const keygenComponents = request.keygenComponents ?? [];
  const hybrid = isHybridSuite(request.suiteId, signatureComponents);

  const baseResult: Omit<BrowserVerifyResult, "overall" | "summary"> = {
    checks: [],
    hybrid,
    structureOk: true,
    structureDetail: "",
    tampered: null,
    toggles,
  };

  const signedMessage = decodeOrNull(request.signedMessageB64);
  const signature = decodeOrNull(request.signatureB64);
  if (!signedMessage || !signature) {
    return {
      ...baseResult,
      structureOk: false,
      structureDetail: "The signed message or signature blob is not valid base64.",
      overall: "failed",
      summary: "Verification failed: malformed signed message or signature returned by the API.",
    };
  }

  let effectiveMessage = signedMessage;
  let effectiveSignature = signature;
  let tampered: BrowserVerifyResult["tampered"] = null;
  if (tamper === "message") {
    const flipped = flipLastByte(signedMessage);
    if (!flipped) {
      return {
        ...baseResult,
        structureOk: false,
        structureDetail: "The tamper control could not flip a byte of an empty signed message.",
        overall: "failed",
        summary: "Verification failed: signed message is empty.",
      };
    }
    effectiveMessage = flipped.bytes;
    tampered = { target: "message", offset: flipped.offset };
  } else if (tamper === "signature") {
    const flipped = flipLastByte(signature);
    if (!flipped) {
      return {
        ...baseResult,
        structureOk: false,
        structureDetail: "The tamper control could not flip a byte of an empty signature.",
        overall: "failed",
        summary: "Verification failed: signature blob is empty.",
      };
    }
    effectiveSignature = flipped.bytes;
    tampered = { target: "signature", offset: flipped.offset };
  }

  let structureOk = true;
  let structureDetail = "";
  let hybridParts: Uint8Array[] | null = null;

  if (hybrid) {
    if (signatureComponents.length === 2) {
      hybridParts = decodeLengthPrefixedComponents(effectiveSignature, 2);
      if (!hybridParts) {
        structureOk = false;
        structureDetail =
          "Hybrid signature blob is not a two-component length-prefixed signature (a half is missing or malformed).";
      }
    } else {
      structureOk = false;
      structureDetail = `Hybrid suite requires exactly two returned signature components (Ed25519 + ML-DSA-65); received ${signatureComponents.length}.`;
    }
  } else if (signatureComponents.length > 1) {
    structureOk = false;
    structureDetail = `Suite ${request.suiteId} is not hybrid but returned ${signatureComponents.length} signature components.`;
  }

  const descriptors: { algorithm: string; component?: SignatureComponent; index: number }[] =
    signatureComponents.length > 0
      ? signatureComponents.map((component, index) => ({
          algorithm: component.algorithm,
          component,
          index,
        }))
      : (() => {
          const fallback = suiteAlgorithmFallback(request.suiteId);
          if (!fallback) {
            return [];
          }
          return [{ algorithm: fallback, index: 0 }];
        })();

  if (descriptors.length === 0) {
    return {
      ...baseResult,
      checks: [],
      structureOk: false,
      structureDetail: `No browser verifier or components are available for suite ${request.suiteId}.`,
      tampered,
      overall: "unavailable",
      summary: `No component of suite ${request.suiteId} can be verified in this browser bundle.`,
    };
  }

  let contextBytes: Uint8Array;
  try {
    contextBytes = new TextEncoder().encode(request.domainTag);
  } catch {
    contextBytes = new Uint8Array();
  }

  const checks: BrowserVerifyCheck[] = descriptors.map((descriptor) => {
    const { algorithm, component, index } = descriptor;
    const half = algorithmHalf(algorithm);
    const enabled = half === "pq" ? toggles.pqEnabled : toggles.classicalEnabled;
    if (!enabled) {
      return {
        algorithm,
        half,
        status: "skipped",
        detail:
          half === "pq"
            ? "PQ half disabled by toggle (downgrade demonstration)."
            : "Classical half disabled by toggle (downgrade demonstration).",
      };
    }

    if (half === "classical") {
      const normalized = normalizeAlgorithm(algorithm);
      if (normalized === "ed25519" || normalized.includes("ed25519")) {
        return {
          algorithm,
          half,
          status: "unavailable",
          detail: ED25519_UNAVAILABLE_DETAIL,
        };
      }
      return {
        algorithm,
        half,
        status: "unavailable",
        detail: `No classical verifier for ${algorithm} is available in this browser bundle.`,
      };
    }

    const verifier = resolvePqVerifier(algorithm);
    if (!verifier) {
      return {
        algorithm,
        half,
        status: "unavailable",
        detail: `@noble/post-quantum does not export a verifier for ${algorithm} in this bundle.`,
      };
    }

    const publicKey = findPublicKeyBytes(
      algorithm,
      index,
      keygenComponents,
      signatureComponents,
      request.publicKeyB64 ?? null,
      hybrid,
    );
    if (!publicKey) {
      return {
        algorithm,
        half,
        status: "failed",
        detail: `No public key was returned for ${algorithm}, so the signature cannot be checked.`,
      };
    }

    let signatureBytes: Uint8Array | null;
    if (hybrid) {
      signatureBytes = hybridParts?.[index] ?? null;
      if (!signatureBytes && component) {
        signatureBytes = decodeOrNull(component.signature_b64);
      }
    } else {
      signatureBytes = effectiveSignature;
      if (!signatureBytes && component) {
        signatureBytes = decodeOrNull(component.signature_b64);
      }
    }
    if (!signatureBytes) {
      return {
        algorithm,
        half,
        status: "failed",
        detail: `The ${algorithm} component signature could not be decoded from the hybrid blob.`,
      };
    }

    try {
      const verified = verifier.verify(signatureBytes, effectiveMessage, publicKey, {
        context: contextBytes,
      });
      return verified
        ? {
            algorithm,
            half,
            status: "verified",
            detail: "Signature verified with @noble/post-quantum in this browser.",
          }
        : {
            algorithm,
            half,
            status: "failed",
            detail:
              "Signature did not verify against the returned signed message, public key and domain-tag context.",
          };
    } catch (error) {
      return {
        algorithm,
        half,
        status: "failed",
        detail: `Verifier threw: ${error instanceof Error ? error.message : String(error)}`,
      };
    }
  });

  const failedChecks = checks.filter((check) => check.status === "failed");
  const skippedChecks = checks.filter((check) => check.status === "skipped");
  const unavailableChecks = checks.filter((check) => check.status === "unavailable");
  const verifiedChecks = checks.filter((check) => check.status === "verified");

  let overall: OverallStatus;
  let summary: string;

  if (!structureOk) {
    overall = "failed";
    summary = `Verification failed: ${structureDetail}`;
  } else if (failedChecks.length > 0) {
    overall = "failed";
    const first = failedChecks[0]!;
    summary = `Verification failed: ${first.algorithm} (${first.detail})`;
  } else if (skippedChecks.length > 0) {
    overall = "failed";
    const first = skippedChecks[0]!;
    summary = hybrid
      ? `Verification failed: hybrid verification requires both halves; ${first.algorithm} half is disabled (${first.detail})`
      : `Verification failed: ${first.algorithm} is disabled by toggle.`;
  } else if (hybrid) {
    if (unavailableChecks.length > 0) {
      overall = "incomplete";
      summary =
        "Hybrid requires both halves: the PQ half verified in the browser, but the classical half is unavailable in this browser bundle. Full hybrid verification is not claimed.";
    } else if (verifiedChecks.length === checks.length && checks.length > 0) {
      overall = "verified";
      summary = "All hybrid components verified in the browser.";
    } else {
      overall = "unavailable";
      summary = "No hybrid component could be verified in this browser bundle.";
    }
  } else if (verifiedChecks.length === checks.length && checks.length > 0) {
    overall = "verified";
    summary = "Signature verified in the browser against the returned signed message and public key.";
  } else if (verifiedChecks.length > 0) {
    overall = "incomplete";
    summary = "Some components verified in the browser, but others are unavailable.";
  } else {
    overall = "unavailable";
    summary = `No component of suite ${request.suiteId} can be verified in this browser bundle.`;
  }

  if (tampered && overall === "failed") {
    summary = `${summary} (Tamper control flipped one byte of the signed ${tampered.target} at offset ${tampered.offset}.)`;
  }

  return {
    overall,
    summary,
    checks,
    hybrid,
    structureOk,
    structureDetail,
    tampered,
    toggles,
  };
}

export function browserVerifierSupport() {
  return {
    library: "@noble/post-quantum",
    algorithms: [...NOBLE_ALGORITHM_NAMES],
    ed25519Available: false,
  };
}
