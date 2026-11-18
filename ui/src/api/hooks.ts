import {
  useMutation,
  useQuery,
  useQueryClient,
  type UseMutationOptions,
  type UseQueryOptions,
} from "@tanstack/react-query";

import {
  api,
  type AttackListResponse,
  type AttackReplayRequest,
  type AttackReplayResponse,
  type DecisionPage,
  type DecisionQueryParams,
  type EnvInfo,
  type HealthResponse,
  type KemSealRequest,
  type KemSealResponse,
  type PqcBenchmarkRequest,
  type PqcBenchmarkResult,
  type PqcKeygenRequest,
  type PqcKeygenResponse,
  type PqcSignRequest,
  type PqcSignResponse,
  type PqcSuitesResponse,
  type ProtocolListResponse,
  type ResultsSummary,
  type RunConfig,
  type RunInfo,
  type RunListParams,
  type RunListResponse,
  type TokenInspectRequest,
  type TokenInspection,
} from "@/api/client";

export const queryKeys = {
  health: ["health"] as const,
  protocols: ["protocols"] as const,
  attacks: ["attacks"] as const,
  runs: ["runs"] as const,
  runsList: (params: RunListParams) => ["runs", "list", params] as const,
  run: (runId: string) => ["runs", "detail", runId] as const,
  runSummary: (runId: string) => ["runs", "detail", runId, "summary"] as const,
  runDecisions: (runId: string, params: DecisionQueryParams) =>
    ["runs", "detail", runId, "decisions", params] as const,
  env: ["env"] as const,
  pqcSuites: ["pqc", "suites"] as const,
};

type QueryOptions<TData> = Omit<UseQueryOptions<TData>, "queryKey" | "queryFn">;

export function useHealthQuery(options?: QueryOptions<HealthResponse>) {
  return useQuery<HealthResponse>({
    queryKey: queryKeys.health,
    queryFn: () => api.health(),
    retry: false,
    staleTime: 5_000,
    refetchInterval: 15_000,
    refetchOnWindowFocus: true,
    ...options,
  });
}

export function useProtocolsQuery(options?: QueryOptions<ProtocolListResponse>) {
  return useQuery<ProtocolListResponse>({
    queryKey: queryKeys.protocols,
    queryFn: () => api.listProtocols(),
    staleTime: 60_000,
    ...options,
  });
}

export function useAttacksQuery(options?: QueryOptions<AttackListResponse>) {
  return useQuery<AttackListResponse>({
    queryKey: queryKeys.attacks,
    queryFn: () => api.listAttacks(),
    staleTime: 60_000,
    ...options,
  });
}

export function useRunsQuery(params: RunListParams = {}, options?: QueryOptions<RunListResponse>) {
  return useQuery<RunListResponse>({
    queryKey: queryKeys.runsList(params),
    queryFn: () => api.listRuns(params),
    ...options,
  });
}

export function useRunQuery(runId: string | null | undefined, options?: QueryOptions<RunInfo>) {
  return useQuery<RunInfo>({
    queryKey: queryKeys.run(runId ?? ""),
    queryFn: () => api.getRun(runId as string),
    enabled: Boolean(runId) && (options?.enabled ?? true),
    ...options,
  });
}

export function useRunSummaryQuery(
  runId: string | null | undefined,
  options?: QueryOptions<ResultsSummary>,
) {
  return useQuery<ResultsSummary>({
    queryKey: queryKeys.runSummary(runId ?? ""),
    queryFn: () => api.getRunSummary(runId as string),
    enabled: Boolean(runId) && (options?.enabled ?? true),
    ...options,
  });
}

export function useRunDecisionsQuery(
  runId: string | null | undefined,
  params: DecisionQueryParams = {},
  options?: QueryOptions<DecisionPage>,
) {
  return useQuery<DecisionPage>({
    queryKey: queryKeys.runDecisions(runId ?? "", params),
    queryFn: () => api.getRunDecisions(runId as string, params),
    enabled: Boolean(runId) && (options?.enabled ?? true),
    ...options,
  });
}

export function useEnvQuery(options?: QueryOptions<EnvInfo>) {
  return useQuery<EnvInfo>({
    queryKey: queryKeys.env,
    queryFn: () => api.getEnv(),
    staleTime: 60_000,
    ...options,
  });
}

export function usePqcSuitesQuery(options?: QueryOptions<PqcSuitesResponse>) {
  return useQuery<PqcSuitesResponse>({
    queryKey: queryKeys.pqcSuites,
    queryFn: () => api.listPqcSuites(),
    staleTime: 60_000,
    ...options,
  });
}

export function useCreateRunMutation(
  options?: UseMutationOptions<RunInfo, Error, RunConfig>,
) {
  const queryClient = useQueryClient();
  return useMutation<RunInfo, Error, RunConfig>({
    mutationFn: (config) => api.createRun(config),
    ...options,
    onSuccess: (data, variables, context, meta) => {
      void queryClient.invalidateQueries({ queryKey: queryKeys.runs });
      options?.onSuccess?.(data, variables, context, meta);
    },
  });
}

export function usePqcBenchmarkMutation(
  options?: UseMutationOptions<PqcBenchmarkResult, Error, PqcBenchmarkRequest>,
) {
  return useMutation<PqcBenchmarkResult, Error, PqcBenchmarkRequest>({
    mutationFn: (request) => api.runPqcBenchmark(request),
    ...options,
  });
}

export function usePqcKeygenMutation(
  options?: UseMutationOptions<PqcKeygenResponse, Error, PqcKeygenRequest>,
) {
  return useMutation<PqcKeygenResponse, Error, PqcKeygenRequest>({
    mutationFn: (request) => api.pqcKeygen(request),
    ...options,
  });
}

export function usePqcSignMutation(
  options?: UseMutationOptions<PqcSignResponse, Error, PqcSignRequest>,
) {
  return useMutation<PqcSignResponse, Error, PqcSignRequest>({
    mutationFn: (request) => api.pqcSign(request),
    ...options,
  });
}

export function usePqcKemSealMutation(
  options?: UseMutationOptions<KemSealResponse, Error, KemSealRequest>,
) {
  return useMutation<KemSealResponse, Error, KemSealRequest>({
    mutationFn: (request) => api.pqcKemSeal(request),
    ...options,
  });
}

export function useInspectTokenMutation(
  options?: UseMutationOptions<TokenInspection, Error, TokenInspectRequest>,
) {
  return useMutation<TokenInspection, Error, TokenInspectRequest>({
    mutationFn: (request) => api.inspectToken(request),
    ...options,
  });
}

export function useReplayAttackMutation(
  options?: UseMutationOptions<AttackReplayResponse, Error, AttackReplayRequest>,
) {
  return useMutation<AttackReplayResponse, Error, AttackReplayRequest>({
    mutationFn: (request) => api.replayAttack(request),
    ...options,
  });
}
