import { ml_dsa44, ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

import { bytesToBase64 } from "../format";
import type {
  EnvInfo,
  PqcBenchmarkResult,
  PqcSuiteInfo,
  PqcSuitesResponse,
} from "../types";

export const encoder = new TextEncoder();

export function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

export function parseRequestBody<T>(init?: RequestInit): T {
  return JSON.parse(String(init?.body ?? "{}")) as T;
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

/** Same `[u32 length | bytes]` encoding the API uses for hybrid keys and signatures. */
export function encodeComponents(...parts: Uint8Array[]): Uint8Array {
  const chunks: Uint8Array[] = [];
  for (const part of parts) {
    const header = new Uint8Array(4);
    const view = new DataView(header.buffer);
    view.setUint32(0, part.length, false);
    chunks.push(header, part);
  }
  return concatBytes(...chunks);
}

export function buildSignedMessage(
  suiteId: string,
  domainTag: string,
  payload: Uint8Array,
): Uint8Array {
  return concatBytes(encoder.encode(domainTag), encoder.encode(suiteId), payload);
}

export interface KeyMaterial {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  /** Signature byte length produced by the real library for a probe message. */
  signatureBytes: number;
}

let cachedMldsa44: KeyMaterial | null = null;
let cachedMldsa65: KeyMaterial | null = null;

export function mldsa44Material(): KeyMaterial {
  if (!cachedMldsa44) {
    const keys = ml_dsa44.keygen(new Uint8Array(32).fill(7));
    const probe = new Uint8Array([0]);
    const signature = ml_dsa44.sign(probe, keys.secretKey, { extraEntropy: false });
    cachedMldsa44 = {
      publicKey: keys.publicKey,
      secretKey: keys.secretKey,
      signatureBytes: signature.length,
    };
  }
  return cachedMldsa44;
}

export function mldsa65Material(): KeyMaterial {
  if (!cachedMldsa65) {
    const keys = ml_dsa65.keygen(new Uint8Array(32).fill(9));
    const probe = new Uint8Array([0]);
    const signature = ml_dsa65.sign(probe, keys.secretKey, { extraEntropy: false });
    cachedMldsa65 = {
      publicKey: keys.publicKey,
      secretKey: keys.secretKey,
      signatureBytes: signature.length,
    };
  }
  return cachedMldsa65;
}

export function makeMldsa44Suite(overrides: Partial<PqcSuiteInfo> = {}): PqcSuiteInfo {
  const material = mldsa44Material();
  return {
    suite_id: "mldsa44",
    name: "ML-DSA-44",
    components: ["ML-DSA-44"],
    purpose: "Smallest post-quantum signature, per-hop delegation",
    classical: false,
    pq: true,
    hybrid: false,
    standard: ["FIPS 204"],
    security_level: "NIST level 2",
    notes: null,
    pk_bytes: material.publicKey.length,
    sk_bytes: material.secretKey.length,
    sig_bytes: material.signatureBytes,
    available: true,
    ...overrides,
  };
}

export function makeHybridSuite(overrides: Partial<PqcSuiteInfo> = {}): PqcSuiteInfo {
  const pq = mldsa65Material();
  const edPublicKey = new Uint8Array(32).fill(0x42);
  const edSignature = new Uint8Array(64).fill(0x24);
  return {
    suite_id: "hybrid-ed25519-mldsa65",
    name: "Hybrid Ed25519 + ML-DSA-65",
    components: ["Ed25519", "ML-DSA-65"],
    purpose: "Migration-safe default; both component signatures must verify",
    classical: true,
    pq: true,
    hybrid: true,
    standard: ["RFC 8032", "FIPS 204"],
    security_level: "128-bit classical + NIST level 3",
    notes: "Signature blob is length-prefixed [ed_sig][pq_sig]; both checks always run.",
    pk_bytes: encodeComponents(edPublicKey, pq.publicKey).length,
    sk_bytes: encodeComponents(new Uint8Array(32), pq.secretKey).length,
    sig_bytes: encodeComponents(edSignature, new Uint8Array(pq.signatureBytes)).length,
    available: true,
    ...overrides,
  };
}

export function makeSuitesResponse(
  suites: PqcSuiteInfo[] = [makeMldsa44Suite()],
): PqcSuitesResponse {
  return {
    suites,
    backend: "liboqs",
    liboqs_version: "0.17.0",
    available: true,
  };
}

export function makeEnvInfo(overrides: Partial<EnvInfo> = {}): EnvInfo {
  return {
    schema_version: 1,
    timestamp: "2026-12-26T10:00:00Z",
    os: "Darwin",
    os_release: "25.0.0",
    python_version: "3.12.0",
    python_implementation: "CPython",
    platform_arch: "arm64",
    hardware: {
      cpu: "Test CPU",
      platform: "Darwin-test",
      machine: "arm64",
    },
    libraries: { cryptography: "test", liboqs: "0.17.0" },
    pqc_backend: "liboqs",
    liboqs_version: "0.17.0",
    sig_mechanisms: ["ML-DSA-44"],
    kem_mechanisms: ["ML-KEM-768"],
    git_commit: "abc1234567890abcdef",
    git_dirty: false,
    seeds: [7],
    pqc_suites: ["mldsa44"],
    profile: "host",
    simulated: true,
    ...overrides,
  };
}

export function makeBenchmarkResult(
  overrides: Partial<PqcBenchmarkResult> = {},
): PqcBenchmarkResult {
  const material = mldsa44Material();
  return {
    schema_version: 1,
    benchmark_id: "pqc-test-20261226T100000Z-abc12345",
    generated_at: "2026-12-26T10:00:00Z",
    request: {
      suites: null,
      iterations: 25,
      warmup: 3,
      max_depth: 8,
      seed: 7,
      profile: "host",
    },
    suites: [
      {
        suite_id: "mldsa44",
        sizes: {
          pk_bytes: material.publicKey.length,
          sk_bytes: material.secretKey.length,
          sig_bytes: material.signatureBytes,
        },
        timings: {
          keygen: { median_ns: 120_000, p99_ns: 240_000, mean_ns: 130_000, iterations: 25 },
          sign: { median_ns: 300_000, p99_ns: 600_000, mean_ns: null, iterations: 25 },
          verify: { median_ns: 90_000, p99_ns: 180_000, mean_ns: 95_000, iterations: 25 },
        },
        token_growth_by_depth: [
          {
            depth: 1,
            token_bytes: 500,
            per_hop_delta_bytes: 500,
            verify_p50_ns: 90_000,
            verify_p99_ns: 180_000,
            n: 25,
          },
          {
            depth: 2,
            token_bytes: 1_000,
            per_hop_delta_bytes: 500,
            verify_p50_ns: 180_000,
            verify_p99_ns: 360_000,
            n: 25,
          },
        ],
        verifications_per_second: 11_111,
      },
    ],
    kem: null,
    env: makeEnvInfo(),
    ...overrides,
  };
}

export function base64Of(bytes: Uint8Array): string {
  return bytesToBase64(bytes);
}
