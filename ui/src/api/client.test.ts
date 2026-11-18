import { describe, expect, it, vi } from "vitest";

import {
  ApiError,
  createApiClient,
  getErrorMessage,
  resolveApiBaseUrl,
} from "@/api/client";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

describe("API client", () => {
  it("uses the env override and strips trailing slashes", () => {
    expect(resolveApiBaseUrl()).toMatch(/^https?:\/\//);
    const client = createApiClient({ baseUrl: "http://api.test///" });
    expect(client.baseUrl).toBe("http://api.test");
  });

  it("requests generated paths and parses typed health responses", async () => {
    const fetchImpl = vi.fn().mockResolvedValue(
      jsonResponse({ status: "ok", version: "0.1.0", simulated: true }),
    );
    const client = createApiClient({ baseUrl: "http://api.test", fetchImpl });
    const health = await client.health();

    expect(health.status).toBe("ok");
    expect(fetchImpl).toHaveBeenCalledWith(
      "http://api.test/health",
      expect.objectContaining({
        method: "GET",
        headers: expect.objectContaining({ Accept: "application/json" }),
      }),
    );
  });

  it("serializes run config bodies and query parameters", async () => {
    const fetchImpl = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse({ run_id: "r1" }, 202))
      .mockResolvedValueOnce(jsonResponse({ runs: [], total: 0 }))
      .mockResolvedValueOnce(jsonResponse({ items: [], total: 0, offset: 0, limit: 10 }));
    const client = createApiClient({ baseUrl: "http://api.test", fetchImpl });

    const config = {
      systems: ["vdap"],
      suites: ["ed25519"],
      workload_preset: "quick",
      depth: 4,
      fan_out: 3,
      seed: 1,
      n_seeds: 5,
      narrowing_strategy: "uniform",
      attack_toggles: {
        mode: "all",
        selected: [],
        include_adaptive: false,
        adaptive_budgets: [10, 100, 1000, 10000],
        include_post_freeze: false,
      },
    } as const;
    await client.createRun(config as never);
    expect(fetchImpl.mock.calls[0]?.[0]).toBe("http://api.test/runs");
    expect(fetchImpl.mock.calls[0]?.[1]).toMatchObject({
      method: "POST",
      headers: expect.objectContaining({ "Content-Type": "application/json" }),
    });
    expect(JSON.parse(String(fetchImpl.mock.calls[0]?.[1]?.body))).toMatchObject({
      systems: ["vdap"],
      seed: 1,
    });

    await client.listRuns({ limit: 5, offset: 10 });
    expect(fetchImpl.mock.calls[1]?.[0]).toBe("http://api.test/runs?limit=5&offset=10");

    await client.getRunDecisions("run/1", { limit: 25, system: "vdap", attackId: "scope_widening" });
    expect(fetchImpl.mock.calls[2]?.[0]).toBe(
      "http://api.test/runs/run%2F1/decisions?limit=25&system=vdap&attack_id=scope_widening",
    );
  });

  it("builds SSE URLs with replay, speed and from_seq", () => {
    const client = createApiClient({ baseUrl: "http://api.test" });
    expect(
      client.runEventsUrl("run-1", { replay: true, speed: 4, fromSeq: 12 }),
    ).toBe("http://api.test/runs/run-1/events?replay=true&speed=4&from_seq=12");
  });

  it("surfaces API error detail and code", async () => {
    const fetchImpl = vi
      .fn()
      .mockResolvedValue(jsonResponse({ detail: "Run not found", code: "run_not_found" }, 404));
    const client = createApiClient({ baseUrl: "http://api.test", fetchImpl });

    await expect(client.getRun("missing")).rejects.toMatchObject({
      name: "ApiError",
      status: 404,
      code: "run_not_found",
      message: "Run not found",
    });
  });

  it("wraps network failures with a helpful message", async () => {
    const fetchImpl = vi.fn().mockRejectedValue(new TypeError("Failed to fetch"));
    const client = createApiClient({ baseUrl: "http://api.test", fetchImpl });

    await expect(client.listProtocols()).rejects.toBeInstanceOf(ApiError);
    await expect(client.listProtocols()).rejects.toThrow(/Could not reach the DelegBench API/);
  });

  it("formats unknown and validation errors", async () => {
    const fetchImpl = vi
      .fn()
      .mockResolvedValue(jsonResponse({ detail: [{ msg: "field required" }] }, 422));
    const client = createApiClient({ baseUrl: "http://api.test", fetchImpl });
    await expect(client.listRuns()).rejects.toThrow("field required");

    expect(getErrorMessage(new Error("boom"))).toBe("boom");
    expect(getErrorMessage(new Error("Failed to fetch"))).toMatch(/Could not reach/);
    expect(getErrorMessage("plain")).toBe("plain");
    expect(getErrorMessage(null)).toBe("Unexpected error.");
  });
});
