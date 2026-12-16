import { ml_dsa44, ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import { PqcLabPage } from "@/pages/PqcLabPage";
import { renderWithProviders } from "@/test/render";

import { BenchmarkPanel } from "../BenchmarkPanel";
import { SignatureLab } from "../SignatureLab";
import { SuitePicker } from "../SuitePicker";
import { base64ToBytes, bytesToBase64 } from "../format";
import { DEFAULT_DOMAIN_TAG, type KemBenchmark } from "../types";
import {
  buildSignedMessage,
  encodeComponents,
  encoder,
  jsonResponse,
  makeBenchmarkResult,
  makeHybridSuite,
  makeMldsa44Suite,
  makeSuitesResponse,
  mldsa44Material,
  mldsa65Material,
  parseRequestBody,
} from "./helpers";

type FetchHandler = (url: string, init?: RequestInit) => Response | Promise<Response>;

function stubFetch(handler: FetchHandler) {
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url =
      typeof input === "string"
        ? input
        : input instanceof URL
          ? input.toString()
          : input.url;
    return handler(url, init);
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

interface LoggedRequest {
  url: string;
  body: Record<string, unknown>;
}

/** Mock the exact API endpoints the PQC lab calls, using real noble signatures for the PQ half. */
function installMldsa44Backend() {
  const material = mldsa44Material();
  const requestLog: LoggedRequest[] = [];
  stubFetch(async (url, init) => {
    const method = init?.method ?? "GET";
    if (url.endsWith("/pqc/suites") && method === "GET") {
      return jsonResponse(makeSuitesResponse([makeMldsa44Suite()]));
    }
    if (url.endsWith("/pqc/lab/keygen") && method === "POST") {
      const body = parseRequestBody<{ suite_id: string }>(init);
      requestLog.push({ url, body });
      const publicKeyB64 = bytesToBase64(material.publicKey);
      return jsonResponse({
        key_id: "lab-key-test-0001",
        suite_id: body.suite_id,
        public_key_b64: publicKeyB64,
        public_key_bytes: material.publicKey.length,
        components: [
          {
            algorithm: "ML-DSA-44",
            public_key_b64: publicKeyB64,
            public_key_bytes: material.publicKey.length,
          },
        ],
      });
    }
    if (url.endsWith("/pqc/lab/sign") && method === "POST") {
      const body = parseRequestBody<{
        key_id: string;
        payload_b64: string;
        domain_tag: string;
      }>(init);
      requestLog.push({ url, body });
      const signedMessage = buildSignedMessage(
        "mldsa44",
        body.domain_tag,
        base64ToBytes(body.payload_b64),
      );
      const signature = ml_dsa44.sign(signedMessage, material.secretKey, {
        context: encoder.encode(body.domain_tag),
        extraEntropy: false,
      });
      return jsonResponse({
        suite_id: "mldsa44",
        domain_tag: body.domain_tag,
        signed_message_b64: bytesToBase64(signedMessage),
        signature_b64: bytesToBase64(signature),
        signature_bytes: signature.length,
        components: [
          {
            algorithm: "ML-DSA-44",
            signature_b64: bytesToBase64(signature),
            signature_bytes: signature.length,
            public_key_b64: bytesToBase64(material.publicKey),
          },
        ],
      });
    }
    if (url.endsWith("/pqc/lab/kem/seal") && method === "POST") {
      const body = parseRequestBody<{ plaintext_b64: string; aad_b64: string | null }>(init);
      requestLog.push({ url, body });
      // Synthetic fixture values (the real endpoint's counts are covered by backend tests):
      // 32 B X25519 share + 1,088 B ML-KEM-768 ciphertext + 46 B AEAD ciphertext/tag + 34 B framing.
      const blob = new Uint8Array(1_200);
      return jsonResponse({
        blob_b64: bytesToBase64(blob),
        blob_bytes: blob.length,
        x25519_share_bytes: 32,
        mlkem_ciphertext_bytes: 1_088,
        aead_ciphertext_bytes: 46,
        components: ["X25519", "ML-KEM-768", "HKDF-SHA256", "AES-256-GCM"],
      });
    }
    throw new Error(`Unexpected request ${method} ${url}`);
  });
  return { requestLog };
}

function installHybridBackend() {
  const pq = mldsa65Material();
  // No Ed25519 verifier is bundled, so the classical component is a placeholder with the
  // correct size. Only the ML-DSA-65 half is a real signature; the UI must report incomplete.
  const classicalPublicKey = new Uint8Array(32).fill(0x22);
  const classicalSignature = new Uint8Array(64).fill(0x11);

  stubFetch(async (url, init) => {
    if (url.endsWith("/pqc/lab/keygen")) {
      const hybridPublicKey = encodeComponents(classicalPublicKey, pq.publicKey);
      return jsonResponse({
        key_id: "lab-key-hybrid-0001",
        suite_id: "hybrid-ed25519-mldsa65",
        public_key_b64: bytesToBase64(hybridPublicKey),
        public_key_bytes: hybridPublicKey.length,
        components: [
          {
            algorithm: "Ed25519",
            public_key_b64: bytesToBase64(classicalPublicKey),
            public_key_bytes: classicalPublicKey.length,
          },
          {
            algorithm: "ML-DSA-65",
            public_key_b64: bytesToBase64(pq.publicKey),
            public_key_bytes: pq.publicKey.length,
          },
        ],
      });
    }
    if (url.endsWith("/pqc/lab/sign")) {
      const body = parseRequestBody<{ payload_b64: string; domain_tag: string }>(init);
      const signedMessage = buildSignedMessage(
        "hybrid-ed25519-mldsa65",
        body.domain_tag,
        base64ToBytes(body.payload_b64),
      );
      const pqSignature = ml_dsa65.sign(signedMessage, pq.secretKey, {
        context: encoder.encode(body.domain_tag),
        extraEntropy: false,
      });
      const blob = encodeComponents(classicalSignature, pqSignature);
      return jsonResponse({
        suite_id: "hybrid-ed25519-mldsa65",
        domain_tag: body.domain_tag,
        signed_message_b64: bytesToBase64(signedMessage),
        signature_b64: bytesToBase64(blob),
        signature_bytes: blob.length,
        components: [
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
            public_key_b64: bytesToBase64(pq.publicKey),
          },
        ],
      });
    }
    throw new Error(`Unexpected request ${url}`);
  });
}

describe("PqcLabPage", () => {
  it("shows the host-measured banner and a loading state while GET /pqc/suites is pending", () => {
    stubFetch(() => new Promise<Response>(() => {}));
    renderWithProviders(<PqcLabPage />, { route: "/pqc" });

    expect(screen.getByTestId("pqc-host-banner")).toHaveTextContent(
      "Host-measured numbers only; run pqc-bench --profile edge on target hardware and import.",
    );
    expect(screen.getByText("Loading PQC suites from GET /pqc/suites…")).toBeInTheDocument();
    expect(screen.getAllByTestId("loading-state").length).toBeGreaterThanOrEqual(1);
  });

  it("shows an error state and retries GET /pqc/suites when the API is unreachable", async () => {
    const user = userEvent.setup();
    const fetchMock = stubFetch(() => {
      throw new TypeError("Failed to fetch");
    });
    renderWithProviders(<PqcLabPage />, { route: "/pqc" });

    expect(await screen.findByTestId("error-state")).toBeInTheDocument();
    expect(screen.getByText("PQC suites unavailable")).toBeInTheDocument();

    const callsBefore = fetchMock.mock.calls.length;
    await user.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(fetchMock.mock.calls.length).toBeGreaterThan(callsBefore));
  });

  it("shows an empty state when the registry returns no suites", async () => {
    stubFetch(() =>
      jsonResponse({
        suites: [],
        backend: "liboqs",
        liboqs_version: "0.17.0",
        available: true,
      }),
    );
    renderWithProviders(<PqcLabPage />, { route: "/pqc" });

    expect(await screen.findByText("No PQC suites available")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Retry suite registry" })).toBeInTheDocument();
    expect(screen.getByText("Select a suite to open the signing demo")).toBeInTheDocument();
  });

  it("runs the ML-DSA-44 keygen → sign → browser verify → tamper → KEM seal flow against the API contract", async () => {
    const user = userEvent.setup();
    const { requestLog } = installMldsa44Backend();
    renderWithProviders(<PqcLabPage />, { route: "/pqc" });

    const card = await screen.findByTestId("suite-card-mldsa44");
    expect(card).toHaveAttribute("aria-pressed", "true");

    await user.click(screen.getByRole("button", { name: "Generate keypair" }));
    const keygenSummary = await screen.findByTestId("keygen-summary");
    expect(keygenSummary).toHaveTextContent("lab-key-test-0001");

    await user.click(screen.getByRole("button", { name: "Sign payload" }));
    const result = await screen.findByTestId("browser-verify-result");
    await waitFor(() => expect(result).toHaveAttribute("data-status", "verified"));
    expect(screen.getByTestId("verify-check-pq-0")).toHaveAttribute("data-status", "verified");
    expect(result).toHaveTextContent("Verified in browser");

    await user.click(screen.getByTestId("tamper-signature"));
    await waitFor(() =>
      expect(screen.getByTestId("browser-verify-result")).toHaveAttribute(
        "data-status",
        "failed",
      ),
    );
    expect(screen.getByTestId("verify-check-pq-0")).toHaveAttribute("data-status", "failed");
    expect(screen.getByTestId("browser-verify-result")).toHaveTextContent(
      /tampered target=signature offset=\d+/,
    );
    expect(screen.getByText("Verification failed")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Seal envelope" }));
    const x25519Row = await screen.findByTestId("kem-row-x25519");
    expect(x25519Row).toHaveTextContent("32 B");
    expect(x25519Row).toHaveTextContent("2.7%");
    expect(screen.getByTestId("kem-row-mlkem")).toHaveTextContent("1,088 B");
    expect(screen.getByTestId("kem-row-mlkem")).toHaveTextContent("90.7%");
    expect(screen.getByTestId("kem-row-aead")).toHaveTextContent("46 B");
    expect(screen.getByTestId("kem-row-overhead")).toHaveTextContent("34 B");
    expect(screen.getByTestId("kem-row-overhead")).toHaveTextContent("2.8%");
    expect(screen.getByTestId("kem-row-total")).toHaveTextContent("1,200 B");
    expect(screen.getByTestId("kem-row-total")).toHaveTextContent("100.0%");

    const signRequest = requestLog.find((entry) => entry.url.endsWith("/pqc/lab/sign"));
    expect(signRequest?.body.key_id).toBe("lab-key-test-0001");
    expect(signRequest?.body.domain_tag).toBe(DEFAULT_DOMAIN_TAG);
    const decodedPayload = new TextDecoder().decode(
      base64ToBytes(String(signRequest?.body.payload_b64 ?? "")),
    );
    expect(decodedPayload).toContain('"sub": "agent:researcher"');
  });
});

describe("SuitePicker", () => {
  it("renders API suite cards, exposes selection state and supports click and keyboard selection", async () => {
    const user = userEvent.setup();
    const onSelect = vi.fn();
    const mldsa44 = makeMldsa44Suite();
    const hybrid = makeHybridSuite();

    render(
      <SuitePicker
        data={makeSuitesResponse([mldsa44, hybrid])}
        isPending={false}
        isError={false}
        error={null}
        onRetry={vi.fn()}
        selectedSuiteId="mldsa44"
        onSelect={onSelect}
      />,
    );

    const overview = screen.getByTestId("suite-card-mldsa44");
    expect(overview).toHaveAttribute("aria-pressed", "true");
    expect(overview).toHaveAccessibleName(/ML-DSA-44.*mldsa44/);
    expect(within(overview).getByText("2,420 B")).toBeInTheDocument();
    expect(within(overview).getByText("FIPS 204")).toBeInTheDocument();
    expect(within(overview).getByText("NIST level 2")).toBeInTheDocument();

    const hybridCard = screen.getByTestId("suite-card-hybrid-ed25519-mldsa65");
    expect(hybridCard).toHaveAttribute("aria-pressed", "false");
    expect(hybridCard).toHaveAccessibleName(
      /Hybrid Ed25519 \+ ML-DSA-65.*hybrid-ed25519-mldsa65/,
    );
    expect(within(hybridCard).getByText("hybrid · both required")).toBeInTheDocument();
    expect(screen.getByText("2 suites")).toBeInTheDocument();

    await user.click(hybridCard);
    expect(onSelect).toHaveBeenCalledWith("hybrid-ed25519-mldsa65");

    hybridCard.focus();
    await user.keyboard("{Enter}");
    expect(onSelect).toHaveBeenCalledTimes(2);
  });
});

describe("SignatureLab hybrid downgrade demonstration", () => {
  it("never claims a full hybrid pass, then rejects the signature when either half is disabled or tampered", async () => {
    const user = userEvent.setup();
    installHybridBackend();
    renderWithProviders(<SignatureLab suite={makeHybridSuite()} />);

    expect(screen.getByTestId("toggle-disable-pq")).toBeDisabled();
    expect(screen.getByTestId("toggle-disable-classical")).toBeDisabled();

    await user.click(screen.getByRole("button", { name: "Generate keypair" }));
    expect(await screen.findByTestId("keygen-summary")).toHaveTextContent("lab-key-hybrid-0001");
    // Downgrade controls still require a signed response (the verification-side demo is not a signing option).
    expect(screen.getByTestId("toggle-disable-pq")).toBeDisabled();

    await user.click(screen.getByRole("button", { name: "Sign payload" }));
    await screen.findByTestId("browser-verify-result");
    await waitFor(() =>
      expect(screen.getByTestId("browser-verify-result")).toHaveAttribute(
        "data-status",
        "incomplete",
      ),
    );
    expect(screen.getByTestId("verify-check-classical-0")).toHaveAttribute(
      "data-status",
      "unavailable",
    );
    expect(screen.getByTestId("verify-check-pq-1")).toHaveAttribute("data-status", "verified");
    expect(screen.getByTestId("browser-verify-result")).toHaveTextContent(
      /Full hybrid verification is not claimed/,
    );

    expect(screen.getByTestId("toggle-disable-pq")).toBeEnabled();
    expect(screen.getByTestId("toggle-disable-classical")).toBeEnabled();

    // PQ half disabled: the PQ check is skipped and the hybrid signature is rejected.
    await user.click(screen.getByTestId("toggle-disable-pq"));
    await waitFor(() =>
      expect(screen.getByTestId("browser-verify-result")).toHaveAttribute(
        "data-status",
        "failed",
      ),
    );
    expect(screen.getByTestId("verify-check-pq-1")).toHaveAttribute("data-status", "skipped");
    expect(screen.getByTestId("browser-verify-result")).toHaveTextContent(/requires both halves/);
    expect(screen.getByTestId("browser-verify-result")).toHaveTextContent(
      /ML-DSA-65 half is disabled/,
    );

    // Re-enable PQ, then disable the classical half: still rejected.
    await user.click(screen.getByTestId("toggle-disable-pq"));
    await waitFor(() =>
      expect(screen.getByTestId("browser-verify-result")).toHaveAttribute(
        "data-status",
        "incomplete",
      ),
    );
    await user.click(screen.getByTestId("toggle-disable-classical"));
    await waitFor(() =>
      expect(screen.getByTestId("browser-verify-result")).toHaveAttribute(
        "data-status",
        "failed",
      ),
    );
    expect(screen.getByTestId("verify-check-classical-0")).toHaveAttribute(
      "data-status",
      "skipped",
    );
    expect(screen.getByTestId("verify-check-pq-1")).toHaveAttribute("data-status", "verified");
    expect(screen.getByTestId("browser-verify-result")).toHaveTextContent(
      /Ed25519 half is disabled/,
    );

    // Re-enable both halves and flip a signature byte: the real PQ check fails.
    await user.click(screen.getByTestId("toggle-disable-classical"));
    await waitFor(() =>
      expect(screen.getByTestId("browser-verify-result")).toHaveAttribute(
        "data-status",
        "incomplete",
      ),
    );
    await user.click(screen.getByTestId("tamper-signature"));
    await waitFor(() =>
      expect(screen.getByTestId("browser-verify-result")).toHaveAttribute(
        "data-status",
        "failed",
      ),
    );
    expect(screen.getByTestId("verify-check-pq-1")).toHaveAttribute("data-status", "failed");
    expect(screen.getByTestId("browser-verify-result")).toHaveTextContent(
      /tampered target=signature offset=\d+/,
    );
  });
});

const fixtureStat = (medianNs: number, p99Ns: number) => ({
  median_ns: medianNs,
  p99_ns: p99Ns,
  mean_ns: null,
  iterations: 25,
});

const fixtureKem: KemBenchmark = {
  name: "x25519-mlkem768",
  components: ["X25519", "ML-KEM-768", "HKDF-SHA256", "AES-256-GCM"],
  sizes: { pk_bytes: 1_224, ciphertext_bytes: 1_128, shared_secret_bytes: 32 },
  encapsulate: fixtureStat(40_000, 80_000),
  decapsulate: fixtureStat(50_000, 100_000),
  seal: fixtureStat(100_000, 200_000),
  open: null,
};

describe("BenchmarkPanel", () => {
  it("posts the request, renders charts/tables from the API result with provenance footers, and switches timing statistic", async () => {
    const user = userEvent.setup();
    const result = makeBenchmarkResult({ kem: fixtureKem });
    const bodies: unknown[] = [];
    stubFetch(async (url, init) => {
      if (url.endsWith("/pqc/benchmark")) {
        bodies.push(parseRequestBody(init));
        return jsonResponse(result);
      }
      throw new Error(`Unexpected request ${url}`);
    });

    renderWithProviders(<BenchmarkPanel />);

    expect(screen.getByText("No PQC benchmark result yet")).toBeInTheDocument();
    // The form and the empty state both expose a run button; use the form button.
    await user.click(screen.getAllByRole("button", { name: "Run benchmark" })[0]!);

    expect(await screen.findByText("Latest benchmark result")).toBeInTheDocument();
    expect(bodies[0]).toEqual({
      iterations: 25,
      warmup: 3,
      max_depth: 8,
      seed: 0,
      profile: "host",
    });

    // Summary header + one provenance footer per chart frame.
    expect(screen.getAllByText(result.benchmark_id)).toHaveLength(6);
    expect(screen.getByText("Suite sizes — pk / sk / sig")).toBeInTheDocument();
    expect(screen.getByText("Suite timings — keygen / sign / verify (p99)")).toBeInTheDocument();
    expect(screen.getByText("Token growth by chain depth")).toBeInTheDocument();
    expect(screen.getByText("Per-hop token delta by depth")).toBeInTheDocument();
    expect(screen.getByText("KEM transport · x25519-mlkem768")).toBeInTheDocument();

    // Table values come straight from the result (ns → µs formatting only).
    expect(screen.getAllByText("240.00 µs").length).toBeGreaterThan(0);
    expect(screen.getByText("11,111/s")).toBeInTheDocument();

    const frames = screen.getAllByTestId("chart-frame");
    expect(frames).toHaveLength(5);
    const footers = screen.getAllByTestId("data-provenance-footer");
    expect(footers).toHaveLength(5);
    for (const footer of footers) {
      expect(footer).toHaveTextContent(result.benchmark_id);
      expect(footer).toHaveTextContent("POST /pqc/benchmark");
      expect(footer).toHaveTextContent("25");
      expect(footer).toHaveTextContent("abc1234");
      expect(footer).toHaveTextContent("SIMULATED");
      expect(within(footer).getByTestId("provenance-simulated-badge")).toBeInTheDocument();
    }
    expect(footers[0]).toHaveTextContent("size comparison");
    expect(footers[1]).toHaveTextContent("timing comparison");
    expect(footers[2]).toHaveTextContent("token growth");
    expect(footers[3]).toHaveTextContent("per-hop delta");
    expect(footers[4]).toHaveTextContent("KEM transport");
    expect(footers[0]).toHaveTextContent("iter requested 25");
    expect(footers[0]).not.toHaveTextContent("capped");

    const kemFrame = frames[4]!;
    expect(within(kemFrame).getByText("1,224 B")).toBeInTheDocument();
    expect(within(kemFrame).getByText("1,128 B")).toBeInTheDocument();
    expect(within(kemFrame).getByText("32 B")).toBeInTheDocument();
    expect(within(kemFrame).getByText("40.00 µs")).toBeInTheDocument();
    expect(within(kemFrame).getByText("50.00 µs")).toBeInTheDocument();
    expect(within(kemFrame).getAllByText("100.00 µs")).toHaveLength(2);
    expect(within(kemFrame).getByText("200.00 µs")).toBeInTheDocument();

    const timingFrame = frames[1]!;
    await user.click(within(timingFrame).getByText("median"));
    expect(
      await screen.findByText("Suite timings — keygen / sign / verify (median)"),
    ).toBeInTheDocument();
    expect(screen.queryByText("Suite timings — keygen / sign / verify (p99)")).not.toBeInTheDocument();
  });

  it("shows an error state with retry when POST /pqc/benchmark fails and renders no charts", async () => {
    const user = userEvent.setup();
    stubFetch(() => {
      throw new TypeError("Failed to fetch");
    });
    renderWithProviders(<BenchmarkPanel />);

    await user.click(screen.getAllByRole("button", { name: "Run benchmark" })[0]!);

    expect(await screen.findByTestId("error-state")).toBeInTheDocument();
    expect(screen.getByText("PQC benchmark failed")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Retry benchmark" })).toBeInTheDocument();
    expect(screen.queryByTestId("chart-frame")).not.toBeInTheDocument();
  });
});
