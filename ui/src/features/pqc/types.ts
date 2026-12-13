import type { components } from "@/types/api";

type Schemas = components["schemas"];

export type PqcSuiteInfo = Schemas["PqcSuiteInfo"];
export type PqcSuiteBenchmark = Schemas["PqcSuiteBenchmark"];
export type PqcDepthMeasurement = Schemas["PqcDepthMeasurement"];
export type PqcSuiteTimings = Schemas["PqcSuiteTimings"];
export type TimingStats = Schemas["TimingStats"];
export type KeySizes = Schemas["KeySizes"];
export type PqcComponentKey = Schemas["PqcComponentKey"];
export type SignatureComponent = Schemas["SignatureComponent"];
export type KemBenchmark = Schemas["KemBenchmark"];
export type EnvInfo = Schemas["EnvInfo"];
export type PqcSuitesResponse = Schemas["PqcSuitesResponse"];
export type PqcBenchmarkRequest = Schemas["PqcBenchmarkRequest"];
export type PqcBenchmarkResult = Schemas["PqcBenchmarkResult"];
export type PqcKeygenResponse = Schemas["PqcKeygenResponse"];
export type PqcSignResponse = Schemas["PqcSignResponse"];
export type KemSealResponse = Schemas["KemSealResponse"];

export const DEFAULT_DOMAIN_TAG = "DELEGBENCH/v1/delegation-link";
