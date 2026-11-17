import type { components } from "@/types/api";

type Schemas = components["schemas"];

export type HealthResponse = Schemas["HealthResponse"];
export type ProtocolListResponse = Schemas["ProtocolListResponse"];
export type AttackListResponse = Schemas["AttackListResponse"];
export type RunListResponse = Schemas["RunListResponse"];
export type RunInfo = Schemas["RunInfo"];
export type RunConfig = Schemas["RunConfig"];
export type RunStatus = Schemas["RunStatus"];
export type ResultsSummary = Schemas["ResultsSummary"];
export type DecisionPage = Schemas["DecisionPage"];
export type PqcSuitesResponse = Schemas["PqcSuitesResponse"];
export type PqcBenchmarkRequest = Schemas["PqcBenchmarkRequest"];
export type PqcBenchmarkResult = Schemas["PqcBenchmarkResult"];
export type EnvInfo = Schemas["EnvInfo"];
export type AttackReplayRequest = Schemas["AttackReplayRequest"];
export type AttackReplayResponse = Schemas["AttackReplayResponse"];
export type TokenInspectRequest = Schemas["TokenInspectRequest"];
export type TokenInspection = Schemas["TokenInspection"];
export type PqcKeygenRequest = Schemas["PqcKeygenRequest"];
export type PqcKeygenResponse = Schemas["PqcKeygenResponse"];
export type PqcSignRequest = Schemas["PqcSignRequest"];
export type PqcSignResponse = Schemas["PqcSignResponse"];
export type KemSealRequest = Schemas["KemSealRequest"];
export type KemSealResponse = Schemas["KemSealResponse"];
export type Provenance = Schemas["Provenance"];

export const DEFAULT_API_BASE_URL = "http://localhost:8000";

export function resolveApiBaseUrl(): string {
  const configured = import.meta.env.VITE_API_BASE_URL ?? DEFAULT_API_BASE_URL;
  return configured.replace(/\/+$/, "");
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string | null;
  readonly path: string;

  constructor(message: string, options: { status: number; code?: string | null; path: string }) {
    super(message);
    this.name = "ApiError";
    this.status = options.status;
    this.code = options.code ?? null;
    this.path = options.path;
  }
}

export function getErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    return error.message;
  }
  if (error instanceof Error && error.message) {
    if (error.message === "Failed to fetch" || error.name === "TypeError") {
      return "Could not reach the DelegBench API. Is it running on the configured base URL?";
    }
    return error.message;
  }
  if (typeof error === "string" && error.length > 0) {
    return error;
  }
  return "Unexpected error.";
}

async function parseErrorDetail(response: Response): Promise<{ detail: string; code: string | null }> {
  let detail = response.statusText || `Request failed with status ${response.status}`;
  let code: string | null = null;
  const contentType = response.headers.get("content-type") ?? "";
  if (contentType.includes("application/json")) {
    try {
      const body: unknown = await response.json();
      if (body && typeof body === "object") {
        const record = body as Record<string, unknown>;
        if (typeof record.code === "string") {
          code = record.code;
        }
        const rawDetail = record.detail;
        if (typeof rawDetail === "string" && rawDetail.length > 0) {
          detail = rawDetail;
        } else if (Array.isArray(rawDetail)) {
          detail = rawDetail
            .map((item) => {
              if (item && typeof item === "object") {
                const msg = (item as Record<string, unknown>).msg;
                if (typeof msg === "string") {
                  return msg;
                }
              }
              return null;
            })
            .filter((item): item is string => Boolean(item))
            .join("; ") || detail;
        } else if (typeof record.message === "string") {
          detail = record.message;
        }
      }
    } catch {
      // Non-JSON error body: keep status text.
    }
  }
  return { detail, code };
}

export interface RunListParams {
  limit?: number;
  offset?: number;
}

export interface DecisionQueryParams {
  offset?: number;
  limit?: number;
  system?: string;
  attackId?: string;
}

export interface EventStreamOptions {
  replay?: boolean;
  speed?: number;
  fromSeq?: number;
}

export interface ApiClientOptions {
  baseUrl?: string;
  fetchImpl?: typeof fetch;
}

interface RequestOptions {
  method?: "GET" | "POST";
  body?: unknown;
  signal?: AbortSignal;
}

function toStringParams(params: Record<string, string | number | boolean | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined) {
      search.set(key, String(value));
    }
  }
  const text = search.toString();
  return text ? `?${text}` : "";
}

export function createApiClient(options: ApiClientOptions = {}) {
  const baseUrl = (options.baseUrl ?? resolveApiBaseUrl()).replace(/\/+$/, "");
  const fetchImpl = options.fetchImpl ?? ((input, init) => globalThis.fetch(input, init));

  async function request<T>(path: string, init: RequestOptions = {}): Promise<T> {
    const headers: Record<string, string> = { Accept: "application/json" };
    let body: string | undefined;
    if (init.body !== undefined) {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(init.body);
    }

    let response: Response;
    try {
      response = await fetchImpl(`${baseUrl}${path}`, {
        method: init.method ?? "GET",
        headers,
        body,
        signal: init.signal,
      });
    } catch (error) {
      if (error instanceof DOMException && error.name === "AbortError") {
        throw error;
      }
      const reason = error instanceof Error ? error.message : "network error";
      throw new ApiError(`Could not reach the DelegBench API (${reason}).`, {
        status: 0,
        code: "network_error",
        path,
      });
    }

    if (!response.ok) {
      const { detail, code } = await parseErrorDetail(response);
      throw new ApiError(detail, { status: response.status, code, path });
    }

    if (response.status === 204) {
      return undefined as T;
    }
    return (await response.json()) as T;
  }

  return {
    baseUrl,
    health: () => request<HealthResponse>("/health"),
    listProtocols: () => request<ProtocolListResponse>("/protocols"),
    listAttacks: () => request<AttackListResponse>("/attacks"),
    listRuns: (params: RunListParams = {}) =>
      request<RunListResponse>(`/runs${toStringParams({ limit: params.limit, offset: params.offset })}`),
    createRun: (config: RunConfig) =>
      request<RunInfo>("/runs", { method: "POST", body: config }),
    getRun: (runId: string) => request<RunInfo>(`/runs/${encodeURIComponent(runId)}`),
    getRunSummary: (runId: string) =>
      request<ResultsSummary>(`/runs/${encodeURIComponent(runId)}/summary`),
    getRunDecisions: (runId: string, params: DecisionQueryParams = {}) =>
      request<DecisionPage>(
        `/runs/${encodeURIComponent(runId)}/decisions${toStringParams({
          offset: params.offset,
          limit: params.limit,
          system: params.system,
          attack_id: params.attackId,
        })}`,
      ),
    runEventsUrl: (runId: string, params: EventStreamOptions = {}) => {
      const query = toStringParams({
        replay: params.replay,
        speed: params.speed,
        from_seq: params.fromSeq,
      });
      return `${baseUrl}/runs/${encodeURIComponent(runId)}/events${query}`;
    },
    getEnv: () => request<EnvInfo>("/env"),
    listPqcSuites: () => request<PqcSuitesResponse>("/pqc/suites"),
    runPqcBenchmark: (requestBody: PqcBenchmarkRequest) =>
      request<PqcBenchmarkResult>("/pqc/benchmark", { method: "POST", body: requestBody }),
    pqcKeygen: (requestBody: PqcKeygenRequest) =>
      request<PqcKeygenResponse>("/pqc/lab/keygen", { method: "POST", body: requestBody }),
    pqcSign: (requestBody: PqcSignRequest) =>
      request<PqcSignResponse>("/pqc/lab/sign", { method: "POST", body: requestBody }),
    pqcKemSeal: (requestBody: KemSealRequest) =>
      request<KemSealResponse>("/pqc/lab/kem/seal", { method: "POST", body: requestBody }),
    inspectToken: (requestBody: TokenInspectRequest) =>
      request<TokenInspection>("/tokens/inspect", { method: "POST", body: requestBody }),
    replayAttack: (requestBody: AttackReplayRequest) =>
      request<AttackReplayResponse>("/attacks/replay", { method: "POST", body: requestBody }),
  };
}

export type ApiClient = ReturnType<typeof createApiClient>;

export const api = createApiClient();
