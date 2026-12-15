import { ml_dsa44, ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";
import { describe, expect, it } from "vitest";

import {
  algorithmHalf,
  browserVerifierSupport,
  decodeLengthPrefixedComponents,
  ED25519_UNAVAILABLE_DETAIL,
  flipLastByte,
  isHybridSuite,
  resolvePqVerifier,
  suiteAlgorithmFallback,
  verifySignedMessage,
  type BrowserVerifyRequest,
} from "../browserVerify";
import { bytesToBase64 } from "../format";
import { DEFAULT_DOMAIN_TAG, type SignatureComponent } from "../types";
import {
  buildSignedMessage,
  encoder,
  encodeComponents,
  mldsa44Material,
  mldsa65Material,
} from "./helpers";

function singleSuiteRequest(overrides: Partial<BrowserVerifyRequest> = {}): BrowserVerifyRequest {
  const material = mldsa44Material();
  const suiteId = "mldsa44";
  const domainTag = DEFAULT_DOMAIN_TAG;
  const payload = encoder.encode(JSON.stringify({ sub: "agent:researcher", scope: "read" }));
  const fullMessage = buildSignedMessage(suiteId, domainTag, payload);
  const signature = ml_dsa44.sign(fullMessage, material.secretKey, {
    context: encoder.encode(domainTag),
    extraEntropy: false,
  });
  const signatureB64 = bytesToBase64(signature);
  const publicKeyB64 = bytesToBase64(material.publicKey);
  return {
    suiteId,
    domainTag,
    signedMessageB64: bytesToBase64(fullMessage),
    signatureB64,
    signatureComponents: [
      {
        algorithm: "ML-DSA-44",
        signature_b64: signatureB64,
        signature_bytes: signature.length,
        public_key_b64: publicKeyB64,
      },
    ],
    keygenComponents: [
      {
        algorithm: "ML-DSA-44",
        public_key_b64: publicKeyB64,
        public_key_bytes: material.publicKey.length,
      },
    ],
    publicKeyB64,
    ...overrides,
  };
}

interface HybridMaterial {
  request: BrowserVerifyRequest;
  blob: Uint8Array;
  pqSignature: Uint8Array;
  pqPublicKey: Uint8Array;
}

function hybridRequest(overrides: Partial<BrowserVerifyRequest> = {}): HybridMaterial {
  const material = mldsa65Material();
  const suiteId = "hybrid-ed25519-mldsa65";
  const domainTag = DEFAULT_DOMAIN_TAG;
  const fullMessage = buildSignedMessage(suiteId, domainTag, encoder.encode("delegation link"));
  // The browser bundle has no Ed25519 verifier, so the classical component is a
  // syntactically valid placeholder. Only the ML-DSA-65 half is a real signature.
  const classicalSignature = new Uint8Array(64).fill(0x11);
  const classicalPublicKey = new Uint8Array(32).fill(0x22);
  const pqSignature = ml_dsa65.sign(fullMessage, material.secretKey, {
    context: encoder.encode(domainTag),
    extraEntropy: false,
  });
  const blob = encodeComponents(classicalSignature, pqSignature);
  const components: SignatureComponent[] = [
    {
      algorithm: "Ed25519",
      signature_b64: bytesToBase64(classicalSignature),
      signature_bytes: classicalSignature.length,
      public_key_b64: bytesToBase64(classicalPublicKey),
    },
    {
      algorithm: "ML-DSA-65",
      signature_b64: bytesToBase64(pqSignature),
      signature_bytes: pqSignature.length,
      public_key_b64: bytesToBase64(material.publicKey),
    },
  ];
  const request: BrowserVerifyRequest = {
    suiteId,
    domainTag,
    signedMessageB64: bytesToBase64(fullMessage),
    signatureB64: bytesToBase64(blob),
    signatureComponents: components,
    keygenComponents: [
      {
        algorithm: "Ed25519",
        public_key_b64: bytesToBase64(classicalPublicKey),
        public_key_bytes: classicalPublicKey.length,
      },
      {
        algorithm: "ML-DSA-65",
        public_key_b64: bytesToBase64(material.publicKey),
        public_key_bytes: material.publicKey.length,
      },
    ],
    publicKeyB64: bytesToBase64(encodeComponents(classicalPublicKey, material.publicKey)),
    ...overrides,
  };
  return {
    request,
    blob,
    pqSignature,
    pqPublicKey: material.publicKey,
  };
}

describe("browserVerify primitives", () => {
  it("resolves @noble/post-quantum verifiers for supported algorithms only", () => {
    expect(resolvePqVerifier("ML-DSA-44")).toBe(ml_dsa44);
    expect(resolvePqVerifier("mldsa65")).toBe(ml_dsa65);
    expect(resolvePqVerifier("ML-DSA-87")).not.toBeNull();
    expect(resolvePqVerifier("SLH_DSA_PURE_SHA2_128S")).toBe(slh_dsa_sha2_128s);
    expect(resolvePqVerifier("slhdsa-sha2-128s")).toBe(slh_dsa_sha2_128s);
    expect(resolvePqVerifier("Falcon-512")).toBeNull();
    expect(resolvePqVerifier("Ed25519")).toBeNull();
  });

  it("classifies classical vs post-quantum halves and hybrid suites", () => {
    expect(algorithmHalf("Ed25519")).toBe("classical");
    expect(algorithmHalf("ECDSA-P256")).toBe("classical");
    expect(algorithmHalf("ML-DSA-65")).toBe("pq");
    expect(algorithmHalf("SLH_DSA_PURE_SHA2_128S")).toBe("pq");
    expect(isHybridSuite("hybrid-ed25519-mldsa65")).toBe(true);
    expect(isHybridSuite("mldsa44", [{ algorithm: "ML-DSA-44" }])).toBe(false);
    expect(
      isHybridSuite("custom", [{ algorithm: "Ed25519" }, { algorithm: "ML-DSA-65" }]),
    ).toBe(true);
    expect(suiteAlgorithmFallback("slhdsa-sha2-128s")).toBe("SLH_DSA_PURE_SHA2_128S");
    expect(suiteAlgorithmFallback("unknown")).toBeNull();
  });

  it("flips one byte without mutating the input", () => {
    const original = new Uint8Array([1, 2, 3]);
    const flipped = flipLastByte(original);
    expect(flipped).not.toBeNull();
    expect(flipped!.offset).toBe(2);
    expect(Array.from(original)).toEqual([1, 2, 3]);
    expect(Array.from(flipped!.bytes)).toEqual([1, 2, 2]);
    expect(flipLastByte(new Uint8Array())).toBeNull();
  });

  it("decodes length-prefixed hybrid components and rejects malformed blobs", () => {
    const first = new Uint8Array([1, 2, 3, 4]);
    const second = new Uint8Array([9, 8]);
    const encoded = encodeComponents(first, second);
    const parts = decodeLengthPrefixedComponents(encoded, 2);
    expect(parts).not.toBeNull();
    expect(Array.from(parts![0]!)).toEqual([1, 2, 3, 4]);
    expect(Array.from(parts![1]!)).toEqual([9, 8]);
    expect(decodeLengthPrefixedComponents(encoded, 3)).toBeNull();
    expect(decodeLengthPrefixedComponents(encoded.slice(0, -1), 2)).toBeNull();
    expect(
      decodeLengthPrefixedComponents(new Uint8Array([...encoded, 0x00]), 2),
    ).toBeNull();
  });

  it("advertises the browser verifier support honestly", () => {
    const support = browserVerifierSupport();
    expect(support.library).toBe("@noble/post-quantum");
    expect(support.algorithms).toContain("ML-DSA-65");
    expect(support.ed25519Available).toBe(false);
  });
});

describe("verifySignedMessage with real ML-DSA signatures", () => {
  it("verifies a real ML-DSA-44 signature over the API signed-message format", () => {
    const result = verifySignedMessage(singleSuiteRequest());
    expect(result.overall).toBe("verified");
    expect(result.hybrid).toBe(false);
    expect(result.structureOk).toBe(true);
    expect(result.tampered).toBeNull();
    expect(result.checks).toHaveLength(1);
    expect(result.checks[0]).toMatchObject({
      algorithm: "ML-DSA-44",
      half: "pq",
      status: "verified",
    });
    expect(result.summary).toContain("verified in the browser");
  });

  it("fails when the signature's last byte is flipped", () => {
    const result = verifySignedMessage(singleSuiteRequest({ tamper: "signature" }));
    expect(result.overall).toBe("failed");
    expect(result.checks[0]?.status).toBe("failed");
    expect(result.tampered?.target).toBe("signature");
    expect(result.summary).toContain("Tamper control flipped one byte of the signed signature");
  });

  it("fails when a signed-message byte is flipped", () => {
    const result = verifySignedMessage(singleSuiteRequest({ tamper: "message" }));
    expect(result.overall).toBe("failed");
    expect(result.checks[0]?.status).toBe("failed");
    expect(result.tampered?.target).toBe("message");
  });

  it("fails when the domain-tag context does not match the signed context", () => {
    const result = verifySignedMessage(
      singleSuiteRequest({ domainTag: "DELEGBENCH/v1/other-message-type" }),
    );
    expect(result.overall).toBe("failed");
    expect(result.checks[0]?.status).toBe("failed");
  });

  it("fails cleanly on malformed base64 from the API", () => {
    const result = verifySignedMessage(singleSuiteRequest({ signatureB64: "*** not base64 ***" }));
    expect(result.overall).toBe("failed");
    expect(result.structureOk).toBe(false);
    expect(result.checks).toHaveLength(0);
    expect(result.summary).toContain("malformed signed message or signature");
  });

  it("reports Ed25519-only suites as unavailable and never as verified", () => {
    const publicKey = new Uint8Array(32).fill(3);
    const signature = new Uint8Array(64).fill(4);
    const result = verifySignedMessage({
      suiteId: "ed25519",
      domainTag: DEFAULT_DOMAIN_TAG,
      signedMessageB64: bytesToBase64(new Uint8Array([1, 2, 3])),
      signatureB64: bytesToBase64(signature),
      signatureComponents: [
        {
          algorithm: "Ed25519",
          signature_b64: bytesToBase64(signature),
          signature_bytes: signature.length,
          public_key_b64: bytesToBase64(publicKey),
        },
      ],
      keygenComponents: [
        { algorithm: "Ed25519", public_key_b64: bytesToBase64(publicKey), public_key_bytes: 32 },
      ],
      publicKeyB64: bytesToBase64(publicKey),
    });
    expect(result.overall).toBe("unavailable");
    expect(result.checks[0]).toMatchObject({ half: "classical", status: "unavailable" });
    expect(result.checks[0]?.detail).toBe(ED25519_UNAVAILABLE_DETAIL);
  });

  it("reports unknown suites with no components as unavailable", () => {
    const result = verifySignedMessage({
      suiteId: "falcon-512",
      domainTag: DEFAULT_DOMAIN_TAG,
      signedMessageB64: bytesToBase64(new Uint8Array([1])),
      signatureB64: bytesToBase64(new Uint8Array([2])),
    });
    expect(result.overall).toBe("unavailable");
    expect(result.structureOk).toBe(false);
    expect(result.checks).toHaveLength(0);
  });
});

describe("hybrid verification and downgrade rejection", () => {
  it("verifies the PQ half and reports the suite as incomplete because Ed25519 is unavailable", () => {
    const hybrid = hybridRequest();
    const result = verifySignedMessage(hybrid.request);
    expect(result.hybrid).toBe(true);
    expect(result.structureOk).toBe(true);
    expect(result.overall).toBe("incomplete");
    expect(result.checks).toHaveLength(2);
    expect(result.checks[0]).toMatchObject({
      algorithm: "Ed25519",
      half: "classical",
      status: "unavailable",
    });
    expect(result.checks[1]).toMatchObject({
      algorithm: "ML-DSA-65",
      half: "pq",
      status: "verified",
    });
    expect(result.summary).toContain("Full hybrid verification is not claimed");
  });

  it("rejects a hybrid signature when the PQ half is disabled (skipped)", () => {
    const result = verifySignedMessage(
      hybridRequest({ toggles: { pqEnabled: false, classicalEnabled: true } }).request,
    );
    expect(result.overall).toBe("failed");
    expect(result.checks[1]?.status).toBe("skipped");
    expect(result.summary).toContain("ML-DSA-65 half is disabled");
    expect(result.summary).toContain("requires both halves");
  });

  it("rejects a hybrid signature when the classical half is disabled (skipped)", () => {
    const result = verifySignedMessage(
      hybridRequest({ toggles: { pqEnabled: true, classicalEnabled: false } }).request,
    );
    expect(result.overall).toBe("failed");
    expect(result.checks[0]?.status).toBe("skipped");
    expect(result.checks[1]?.status).toBe("verified");
    expect(result.summary).toContain("Ed25519 half is disabled");
  });

  it("fails when one byte of the hybrid signature blob is flipped", () => {
    const hybrid = hybridRequest();
    const result = verifySignedMessage({ ...hybrid.request, tamper: "signature" });
    expect(result.overall).toBe("failed");
    expect(result.tampered).toEqual({ target: "signature", offset: hybrid.blob.length - 1 });
    expect(result.checks[1]?.status).toBe("failed");
  });

  it("fails structural validation when the hybrid blob is not two length-prefixed components", () => {
    const hybrid = hybridRequest();
    const result = verifySignedMessage({
      ...hybrid.request,
      signatureB64: bytesToBase64(new Uint8Array([1, 2, 3])),
    });
    expect(result.overall).toBe("failed");
    expect(result.structureOk).toBe(false);
    expect(result.structureDetail).toContain("two-component length-prefixed signature");
  });

  it("fails structural validation when only one component is returned for a hybrid suite", () => {
    const hybrid = hybridRequest();
    const result = verifySignedMessage({
      ...hybrid.request,
      signatureComponents: hybrid.request.signatureComponents?.slice(1),
    });
    expect(result.overall).toBe("failed");
    expect(result.structureOk).toBe(false);
    expect(result.structureDetail).toContain("requires exactly two returned signature components");
  });
});
